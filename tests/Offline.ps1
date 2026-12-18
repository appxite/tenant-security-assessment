# Test-only in-process HTTP handler. It has no network fallback.
if (!('CspTestHandler' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
public sealed class CspTestHandler : HttpMessageHandler {
    public readonly ConcurrentDictionary<string,ConcurrentQueue<Tuple<int,string>>> Routes =
        new ConcurrentDictionary<string,ConcurrentQueue<Tuple<int,string>>>();
    public readonly ConcurrentQueue<string> Seen = new ConcurrentQueue<string>();
    public void Add(string path, int code, string json) {
        Routes.GetOrAdd(path,k=>new ConcurrentQueue<Tuple<int,string>>()).Enqueue(Tuple.Create(code,json));
    }
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken token) {
        var path = req.RequestUri.AbsolutePath;
        Seen.Enqueue(req.Method.Method+" "+req.RequestUri.Host+path+
                     (req.Headers.Contains("MS-ContinuationToken") ? " continuation" : ""));
        Tuple<int,string> value;
        ConcurrentQueue<Tuple<int,string>> queue;
        if(!Routes.TryGetValue(path,out queue) || !queue.TryDequeue(out value))
            value=Tuple.Create(404,"{}");
        var result=new HttpResponseMessage((HttpStatusCode)value.Item1);
        result.Content=new StringContent(value.Item2);
        if(value.Item1==429) result.Headers.RetryAfter=new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.Zero);
        return Task.FromResult(result);
    }
}
'@
}

function New-OfflineToken($Service='Graph',$Tenant='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',$Lifetime=7200) {
    $payload=@{tid=$Tenant; exp=[datetimeoffset]::UtcNow.AddSeconds($Lifetime).ToUnixTimeSeconds()
        scp=if ($Service -eq 'Graph') {'DelegatedAdminRelationship.Read.All GroupMember.Read.All'} else {'user_impersonation'}
        aud=if ($Service -eq 'Graph') {'https://graph.microsoft.com'} else {'https://api.partnercenter.microsoft.com'}}
    $bytes=[Text.Encoding]::UTF8.GetBytes(($payload | ConvertTo-Json -Compress))
    'offline.'+[Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')+'.notSigned'
}

# Offline stand-in for the interactive Azure CLI boundary. Call it inside the module
# scope of a test. Nothing signs in, starts a process or touches a real CLI profile.
# The stand-in signs in to whichever tenant the run asks for. Tokens can override the
# synthetic bearer per service, and SignIns records the scope of every prompt.
function Enable-OfflineCli([hashtable]$Tokens=@{}) {
    $script:OfflineCli=@{
        Tokens=$Tokens; Tenant=''; SignIns=[Collections.Generic.List[string]]::new()
        Profile=Join-Path $TestDrive "CspSecurityAssessment/cli-$([guid]::NewGuid().ToString('N'))"
    }
    Mock Get-AssessmentCliPath { 'never-use-a-real-cli' }
    Mock New-AssessmentCliProfile {
        $null=[IO.Directory]::CreateDirectory($script:OfflineCli.Profile)
        @{Path=$script:OfflineCli.Profile}
    }
    Mock Invoke-AssessmentCliSignIn {
        $script:OfflineCli.Tenant=[string]$Cli.Tenant
        $script:OfflineCli.SignIns.Add([string]$Scope)
    }
    Mock Invoke-AssessmentCli {
        if ($Service -eq 'Account') {
            return [pscustomobject]@{user=@{type='user'};environmentName='AzureCloud';tenantId=$script:OfflineCli.Tenant}
        }
        $token=$script:OfflineCli.Tokens[[string]$Service] ?? (New-OfflineToken $Service ([string]$Tenant))
        [pscustomobject]@{
            tenant=[string]$Tenant; tokenType='Bearer'; accessToken=$token
            expires_on=[datetimeoffset]::UtcNow.AddHours(1).ToUnixTimeSeconds()
        }
    }
}

function New-TestSession($Path,$Handler) {
    @{
        Run=$Path; Attempt='first'; Raw=$true; Retries=1; Auth=@{
            Graph=Test-AccessToken 'offline-graph-value' Graph; Partner=Test-AccessToken 'offline-partner-value' Partner
        }
        Pause=[hashtable]::Synchronized(@{}); Rejected=[hashtable]::Synchronized(@{})
        Client=[Net.Http.HttpClient]::new($Handler)
    }
}

function New-TestOptions($Output) {
    @{
        ExpectedPartnerTenantId=[guid]'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
        StartDate=[datetime]::UtcNow.AddDays(-3).ToString('yyyy-MM-dd'); EndDate=[datetime]::UtcNow.AddDays(-2).ToString('yyyy-MM-dd')
        OutputPath=$Output; TimeZone='Europe/Riga'; IncludeInactiveRelationships=$true; IncludeRawData=$true
        CorrelationToleranceMinutes=5; ThrottleLimit=3; MaxRetryCount=0; AdminAgentsGroupId='11111111-1111-1111-1111-111111111111'
        RiskConfigPath=Join-Path $PSScriptRoot '../config/risk.json'
    }
}

function New-TestContext($Path) {
    $ctx=@{Options=New-TestOptions $Path; Period=Get-AssessmentPeriod '2026-12-10' '2026-12-14' 'Europe/Riga'
        Risk=Read-RiskConfig (Join-Path $PSScriptRoot '../config/risk.json')
        Roles=Read-JsonText ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '../config/roles.json')))
        Stats=[Collections.Generic.List[object]]::new(); Sources=@{}; Log=[IO.TextWriter]::Null; Session=@{Run=$Path;Auth=@{}}
        AsOf=[datetime]::UtcNow; Generated=[datetime]::UtcNow; Partner=@{Name='Offline test partner'}
        Admin=@{Id=''}; Partial=$true; ReportFolder=$Path
    }
    New-AssessmentModel $ctx
    return $ctx
}

# Resolve by the user-facing label so that unrelated reordering cannot change what is tested.
function Get-ReportTestCell($Sheet,[string]$Label,[int]$Row=5) {
    $index=@(for ($i=1;$i -le $Sheet.Dimension.Columns;$i++) {
        if ($Sheet.Cells[4,$i].Text -ceq $Label) { $i }
    })
    if ($index.Count -ne 1) { throw "Expected one '$Label' header on $($Sheet.Name)." }
    return $Sheet.Cells[$Row,$index[0]]
}

function New-TestHandler {
    $h=[CspTestHandler]::new()
    $time=[datetime]::UtcNow.Date.AddDays(-2).AddHours(12).ToString('o')
    $h.Add('/v1/partnerRequests',200,'{"items":[{"requestId":"req1","tenantId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","requestDateTime":"TIME","operationName":"POST /v1/customers/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb/applicationconsents","ipAddress":"192.0.2.4","upn":"user@example.invalid"}]}'.Replace('TIME',$time))
    $h.Add('/v1/profiles/organization',200,'{"tenantId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","companyName":"Offline CSP","domain":"example.invalid","address":{"country":"LV"}}')
    $h.Add('/v1/profiles/mpn',200,'{"mpnId":"12345"}')
    $h.Add('/v1.0/organization',200,'{"value":[{"id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}]}')
    $h.Add('/v1/customers',200,'{"items":[{"id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","companyProfile":{"companyName":"=2+2","domain":"example.invalid"}}]}')
    $h.Add('/v1/auditrecords',200,'{"items":[{"id":"record1","operationDate":"TIME","customerId":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","resourceType":"subscription","operationType":"update_subscription","operationStatus":"succeeded","resourceOldValue":"{\"quantity\":4,\"clientSecret\":\"secret-canary\"}","resourceNewValue":"{\"quantity\":7}","userPrincipalName":"user@example.invalid"},{"id":"record2","operationDate":"TIME","customerId":"cccccccc-cccc-cccc-cccc-cccccccccccc","operationType":"unknown_observed_label","operationStatus":"failed"}]}'.Replace('TIME',$time))
    $h.Add('/v1.0/roleManagement/directory/roleDefinitions',403,'sensitive-error-canary')
    $gdap='/v1.0/tenantRelationships/delegatedAdminRelationships'
    $h.Add($gdap,200,'{"value":[{"id":"relationship-1","customer":{"tenantId":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"},"accessDetails":{"unifiedRoles":[{"roleDefinitionId":"158c047a-c907-4556-b7ef-446551a6b5f7"}]},"status":"active","activatedDateTime":"START","endDateTime":"END"}]}'.Replace('START',[datetime]::UtcNow.AddDays(-10).ToString('o')).Replace('END',[datetime]::UtcNow.AddDays(10).ToString('o')))
    $h.Add("$gdap/relationship-1/accessAssignments",200,'{"value":[{"id":"a1","status":"active","accessContainer":{"accessContainerId":"22222222-2222-2222-2222-222222222222","accessContainerType":"securityGroup"},"accessDetails":{"unifiedRoles":[{"roleDefinitionId":"158c047a-c907-4556-b7ef-446551a6b5f7"}]}}]}')
    foreach ($path in 'requests','operations') { $h.Add("$gdap/relationship-1/$path",200,'{"value":[]}') }
    $h.Add('/v1.0/groups/11111111-1111-1111-1111-111111111111',200,'{"id":"11111111-1111-1111-1111-111111111111","securityEnabled":true,"displayName":"AdminAgents"}')
    foreach ($id in '11111111-1111-1111-1111-111111111111','22222222-2222-2222-2222-222222222222') {
        $h.Add("/v1.0/groups/$id",200,'{"id":"GROUP","displayName":"Security","members":[{"@odata.type":"#microsoft.graph.servicePrincipal","id":"sp1"}]}'.Replace('GROUP',$id))
        $h.Add("/v1.0/groups/$id/members",200,'{"value":[{"@odata.type":"#microsoft.graph.user","id":"user1"}]}')
        $h.Add("/v1.0/groups/$id/transitiveMembers",200,'{"value":[{"@odata.type":"#microsoft.graph.user","id":"user1"},{"@odata.type":"#microsoft.graph.user","id":"nested"}]}')
    }
    return $h
}
