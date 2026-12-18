# Investigation and workbook guide

## Graph-only tenant assessment

`-GraphOnly` produces a standalone `Graph-…xlsx` workbook. The 18 standard sheets retain their numbers so evidence references remain familiar across modes. Sheet 01 shows the assessed tenant, four charts, requested sources and navigation. Use sheets 10 and 11 for sign-in and directory evidence, 12 and 13 for activity by address and application, 16 and 17 for coverage and errors, 18 for scope, 19 for application creation evidence, 21–27 for directory review and 28–29 for enterprise applications and their access. Additional pages and long fields stay within the file.

The activity charts count dated events after deduplication. Users are grouped by user object ID where present, falling back to UPN. **Unavailable** indicates missing access or results. **Excluded** indicates an operator choice. Source completeness includes only requested reads. Disabled preview logs, excluded logs and unsupported partner categories do not reduce it. A completed call measures the available response, subject to licensing and retention.

Directory actions and authentication events are summarized separately. An app name alone is not a unique identifier. A sign-in IP cannot establish the source of a directory change. The app registration sheet joins matching successful creation events to inventory and keeps unmatched inventory entries and failed attempts visible. It does not infer a creator from an adjacent sign-in. CSP risk scoring and GDAP are outside this scope.

## Enterprise applications

Select **Enterprise apps** in overview row 7. An [enterprise application](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals) is represented by a service principal in this tenant. One app registration can have service principals in many tenants. An external app can be added here without a new local registration.

**Sheet 28** uses dated `Add service principal` audit events. Filter **Addition status** to **Added** for the distinct service principal IDs counted in the overview. A successful creation and an identified Application or Legacy type are required. Attempted or repeated additions, unknown times, conflicting or missing IDs, unconfirmed types and other principals such as managed identities remain visible separately. The stable inventory does not provide an authoritative historical creation timeline. Audit retention or deletion before profile lookup can limit coverage. A current object alone never counts as a historical addition.

- **User**, **Direct IP** and **Calling app** come from the addition itself. For automated provisioning, a calling application may be the only recorded actor. **View audit** opens the corresponding sheet 11 record.
- **Home tenant** compares the application's owning organization ID to the assessed directory. An external application can be legitimate. **Verified publisher** shows the name Graph returned. A missing name is inconclusive.
- **Target client ID** identifies the application. **Service principal ID** identifies this tenant's instance. **View registration** opens a unique matching local Entra creation or registration record on sheet 19 if present. It never uses the calling application's ID.
- **Enabled at creation** uses recorded changes. Current name, verified publisher, sign-in audience, enabled state, assignment requirement and SSO mode reflect the profile snapshot. Expand level 2 for identifiers and read timestamps.

**Sheet 29** shows service principal owners, application role assignments and delegated permission grants returned at collection. A service principal and its app registration can have different owners. Each assignment is a row. Each delegated scope has its own row for filtering. Multiple scope rows may share one grant ID. The summary counts distinct grant records per service principal, with a separate count of scope entries. All users means tenant-wide delegated consent. It does not imply actual use by every user or app-only authority.

Use **View access** and **View addition** to move between the two sheets. A completed empty read shows zero. An unavailable or uncollected read cannot establish that the permission or owner list is empty. The snapshot can postdate the assessment period and may be reused on resume. See the collection timestamps. Use sheet 25 for dated permission changes and sheet 10 for observed sign-ins. An addition alone does not increase a customer's risk score.

## Sign-in events and sessions

Both modes use overview row 8 for **Interactive user**, **Non-interactive user**, **Service principal** and **Managed identity** sign-ins. Select a count to jump to the first matching event. For failed reads the link opens the affected coverage entry. Filter **Sign-in type** on sheet 10 to review the available rows. The counts cover dated events. A completed read with no events shows 0. **License (403)**, **Permission missing**, **Preview off** and **Excluded** each describe a different reason a count is missing. **Partial** means gaps remain.

The stable collector uses Graph v1.0. Add `-IncludePreviewSignIns` for separate Graph beta requests for the other three categories. Classification uses Microsoft's recorded sign-in types, then the saved query category when omitted. For a stable user record, the interactive flag identifies background user activity when present. A client application's service principal ID can appear on a user sign-in. It cannot by itself establish workload authentication. Conflicting or unknown categories remain **Unclassified**.

Each row represents one Graph sign-in event. Multiple events may share a **Session ID**. Filter on that field when populated. The script never constructs a session from usernames, IPs or time proximity. **User or workload** shows the recorded user or the workload's name, falling back to a recorded identifier. The sign-in IP belongs to authentication. It does not identify the IP used for a later administrative change.

Where stable and preview feeds repeat an event ID, the filtered preview record is retained once. Expand level 2 for raw and requested type labels, record IDs, UTC times and correlation IDs. Coverage counts reflect returned records before deduplication.

## Directory review in both modes

On the overview, select **Directory review** in row 4. Each category links to the matching table. Select its colored peak score to jump to the highest-priority row. The displayed user or app and IP belong to that row. The peak is the highest operational band, then the highest score in that band. Repeated activity never creates a tenant-wide sum.

The event total counts unique matching directory audits. One event can appear in several categories. **Rows** includes unsuccessful attempts and records with unknown times. **Succeeded** counts dated successes. For sequences, both counts refer to complete chains. **Complete** describes the requested directory reads through acquisition. It cannot establish that Microsoft retained every event or that collection covers later hours of the current day. **Partial**, **Unavailable** and **Excluded** call for a check of sheets 16 and 17. Missing sources do not earn points.

**User** is the initiating user principal name, display name or labeled object ID. **Direct IP** is the IP on that audit's initiating user. **Calling app** is the application identity recorded by the event. **Affected target** is the object or set of objects that changed. **Not recorded** means the source omitted the field. The workbook never substitutes a sign-in IP or the affected user. Expand level 2 for identifiers. Select **View audit** to inspect the sanitized evidence on sheet 11.

### Credential interpretation

Sheet 21 compares old and new lists when both are parseable. An empty list differs from an absent or redacted list. The collector retains valid key GUIDs, controlled types and comparison flags. It discards the original credential values, including descriptions, hints and key material. A generic service principal creation field or empty app setup snapshot cannot establish a credential addition. Explicit credential add and remove operations can establish direction when IDs are missing. Other changes can remain **Change, direction unknown**.

**Possible rotation** requires distinct added and removed key IDs with a matching known type on a single app or service principal object. Both changes may occur in one successful audit or a successful addition may precede a removal within the configured horizon. For two events, inspect **Related record ID** on the removal. Removing the newly added ID alone can indicate rollback. Verify deployment of the new key and retirement of the previous one separately. Pre-1.2 checkpoints may lack the key metadata. Fresh collection is needed to recover available metadata while logs remain in retention.

### How to review a sequence

The sequence table identifies the final actor and IP first. Continue across the row for each step's time, operation, actor, app, direct IP, target and audit link. Use **Elapsed seconds** for fast automated changes. A recent registration of the same app by the same user is called out for context.

Only dated, successful, strictly ordered events can form a chain. The default horizon is 24 hours from the first to last step, inclusive. The nearest prior qualifying event is used. Tied candidates, ambiguous object IDs, display names, UPNs and IPs cannot establish a match.

- A new account receives an active directory role, then the recipient adds a credential. Without a qualifying creation event, the two later steps can still form a pair.
- A newly added owner adds a credential to that same app object.
- A credential addition precedes a grant on the same unique app or service principal object ID.
- The same initiating user deletes a Conditional Access policy or reduces its enforcement, then assigns a role or grants permissions.

These are review leads. Check the change ticket, role scope, assignment duration, affected policies and actual app usage. Events can be part of approved onboarding or deployment. A sequence does not establish that an earlier role was still effective at the last step.

### Directory scoring defaults

Both modes read `DirectoryWeights` in `config/risk.json`. Supply all factors as whole numbers from 0 to 100. Version 1.0 and 1.1 configurations without this section inherit the bundled defaults. Only dated successes earn points.

| Observed evidence | Points |
|---|---:|
| Credential addition / other credential change | 30 / 10 |
| User creation / other lifecycle change | 10 / 5 |
| Group membership or ownership / other group change | 10 / 5 |
| Active role assignment or Azure root self-elevation / other role change | 30 / 10 |
| Consent or app role grant / other app permission or owner change | 30 / 10 |
| Policy deletion or enabled enforcement reduced / other policy change | 30 / 10 |
| Sequence bonus applied once to the step total | 15 |
| CSP customer linkage applied once per qualifying customer | 25 |

The shared thresholds are Low 10, Medium 30, High 60 and Critical 85. Scores are capped at 100. One sequence supplies one review indicator. A new user, role and credential therefore score 85 with High priority. Critical requires two independent indicators. A directory event by itself cannot reach High through a custom weight alone.

In CSP mode, the sequence reference appears in the customer score breakdown only when the final user's object ID is directly recorded on a later successful customer subscription change or consent grant within `SequenceHours` of the last step. The operational score receives `LinkedCustomer` once and gains one review indicator. The original six forensic factors and completeness gate remain unchanged. Graph-only mode never generates customer risk rows.

## Interpret the CSP results

Start with `01_ExecutiveSummary`. Its review list and chart use **Operational Priority**. The first five relevant customers link to their rows in `02_CustomerRisk`. The review order is priority, descending operational score, urgent flag, activity, then tenant ID. Check **Urgent review** separately. Review `16_EvidenceCoverage` before interpreting results.

Most sheets open with a frozen first column and local times. Use the **2** outline button above the column letters for IDs, UTC times and detailed evidence. Choose **1** to return to the compact view. For long values, select the cell and expand the formula bar or apply AutoFit Row Height. Display order and headings can differ from raw field names. When more than one tenant uses a customer name, bracketed tenant ID prefixes distinguish those customers across sheets. Expand level 2 for the full customer tenant ID and original source name where available.

### Trace a subscription change

Follow **Subscription changes** on the overview. Filter **Counted** to TRUE. Each line shows the recorded **User** and **Direct IP** in columns D and E, including repeated attribution on multi-line orders. One successful audit event counts once in the summary. Use **Evidence ID** to reconcile the lines with `09_PartnerCenterAudit`. The expanded **IP source field** identifies the customized data key.

**User** shows the recorded principal name, falling back to a labeled user object ID if available. **System** is the actor label supplied by the audit event. **Not recorded** means the event did not supply a usable value. The report keeps any matched request and sign-in addresses separate in `15_Correlations`. An IP alone cannot identify the person operating a device.

| Worksheet | Purpose |
|---|---|
| 01_ExecutiveSummary | Partner, dates, partial status, urgent customer count, 16 metrics and seven charts. Critical, High and Medium count operational priorities. The separate forensic unknown count measures withheld classifications. |
| 02_CustomerRisk | One row per customer tenant, including historical relationships and audit-only customers. Operational Priority, Risk Score, Evidence Confidence, Forensic Classification and Forensic Score are visible together. Read the score breakdown and expand level 2 for forensic factors, limitations and the full ID. |
| 03_GDAPRelationships | Available relationships, role IDs and names, status, duration, dates, overlap and confidence. |
| 04_GDAPAssignments | Actual group-role mappings, current and dated evidence, strict consent eligibility, broader privileges and same-user prerequisites. |
| 05_AdminAgents | Identity source, validation level and member counts. |
| 06_PrivilegedMembers | One row per group/object. Direct, expanded, transitive and same-user evidence, object type and paired membership changes. |
| 07_ApplicationConsents | Explicit requests, structured grant evidence and unclassified candidate labels, including failed or unresolved activity. Existing consent stays unavailable. |
| 08_SubscriptionChanges | Subscription and related order, transfer and add-on lines, with audit user, direct IP and quantity movement. Counted distinguishes supported changes from contextual activity. |
| 09_PartnerCenterAudit | All in-window partner audit records and request records, including unassigned events. Original fields and sanitized state remain available. |
| 10_EntraSignIns | Sign-ins by user or workload, event type, session ID, result, resource and authentication IP. Preview data is labeled separately. |
| 11_DirectoryAudit | Partner events including application permissions, credentials, roles and group membership. |
| 12_IPAnalysis | Source and attribution specific IP aggregates. An operation may have more than one type of IP evidence. |
| 13_ApplicationAnalysis | Application or service label aggregates. Executing and target roles are separate. A partner service principal ID is not a customer service principal ID. |
| 14_CustomerTimeline | Per-customer activity in time order, including associated partner evidence and GDAP requests and operations. |
| 15_Correlations | Evidence IDs, matching signals, confidence, elapsed seconds and attribution. |
| 16_EvidenceCoverage | Collection units, requirements, range, counts, retries, status, gaps and observed extremes. Observed timestamps are not proof of continuous coverage. |
| 17_CollectionErrors | Collection failures, denied or skipped sources, recovered transient failures and known coverage limitations. |
| 18_Methodology | Applied policy, partner and collection hints, limits, row reconciliation totals and linked worksheet index. |
| 19_NewAppRegistrations | New partner app registration evidence, source availability, results, initiator, IP, client ID and application object ID. Filter Result for unsuccessful attempts. |
| 20_LongFields | Appears when needed. Complete values are split into ordered parts. Each source link returns to the original cell. |
| 21_AppCredentialChanges | App and service principal credentials, safe key metadata, direction and possible rotations. |
| 22_UserLifecycle | Created, invited, updated, enabled, disabled, deleted and restored users. |
| 23_GroupChanges | Group settings, lifecycle, membership and ownership. |
| 24_PrivilegedRoles | Directory roles, eligibility and PIM workflows. Azure root User Access Administrator elevation and removal are labeled separately. |
| 25_AppPermissions | Consent, grants, revocations, requested or exposed permissions and app owners. |
| 26_ConditionalAccess | Policy creation, changes, deletion and available enforcement states. |
| 27_SuspiciousSequences | Ordered findings, operational score, per-step attribution and links to source events. |
| 28_NewEnterpriseApps | Dated enterprise application additions, historical attribution, provisioning, current settings and links to access. |
| 29_EnterpriseAppAccess | Current service principal owners, assigned application permissions and individual delegated scopes. |

### Standalone workbook

All standard sheets (28 for CSP or 18 for Graph only), additional evidence rows and oversized report values travel in one Excel file. You can rename the file, move it and review it offline. The diagnostic log, optional raw exports, manifest and resumable checkpoints stay in the private run folder. Preserve that folder for independent verification.

Tables with more than 25,000 data rows continue on numbered tabs such as `09_PartnerCenterAudit_002`. Sheets 27 and 28 use 20,000 rows per page to allow up to three links per row. Use **Previous** and **Next** on row 3. Filters apply to one tab at a time. Sheet 18 shows table totals, and the dashboard and customer links go directly to the correct tab and row.

For a **Full value** link, filter `20_LongFields` by **Reference** and read **Text in part order** in ascending **Part** order across the numbered tabs. Concatenate without separators. If **Encoding** is **Base64**, decode the combined text as UTF-8 to recover control characters and other content that cannot be represented reliably in an Excel cell. Expand outline level 2 on the source tab to see hidden technical fields. ImportExcel supplies EPPlus. External values are literal cells. All navigation links are internal.

### Review app registrations

The overview link shows a count of **evidence rows**. A partner-program registration and an Entra creation event can describe the same app. The inventory covers existing partner applications whose registration time falls inside the local investigation dates. It cannot cover apps already deleted. A matching successful Entra creation audit and inventory object share one row if the target object ID matches and any known client IDs agree. Other audit events remain separate, including failed attempts. A Partner Center registration event alone does not establish Entra creation.

**Local time** is the event time, or the inventory creation time when only inventory is available. Expand level **2** for UTC, evidence IDs, correlation details, and the calling application. **Target client ID** and **Target object ID** refer to the registered app. **Calling app** identifies the actor application when provided. An inventory entry alone establishes neither the person nor the IP address. Credential changes, service principal additions and consent grants stay in their respective evidence sources. These rows do not raise a customer's score.

The sheet lists whether each source was read, partial, unavailable or absent from the acquisition. An empty table with gaps cannot rule out registrations. Check sheets 09, 11, 16 and 17 for the source records and collection limits.

## Dates and history

Use local calendar days. December 10–14, 2026 in Riga corresponds to the UTC half-open interval `[2026-12-09T22:00:00Z, 2026-12-14T22:00:00Z)`. Convert the two local midnights independently for daylight-saving changes. Calendar days count distinct local dates touched. Hours use actual elapsed time. The percentage is the union of clipped intervals divided by investigation duration. Potential and confirmed intervals are calculated separately. Gaps remain excluded even when the displayed earliest and latest times span them.

- **Confirmed** requires dated lifecycle evidence, or explicit activation and consistent service dates for the relationship. Assignment exposure requires bounded successful events with the same assignment ID, explicit roles and security group. Relationship confidence does not establish assignment history.
- **Partially confirmed** indicates dated but incomplete evidence, for example a terminated object without an independently observed termination event.
- **Inferred from current configuration** designates a snapshot without corresponding historical facts.
- **Unknown** includes contradictory dates or missing activation. No substitution of creation, last modification or a termination request for an effective transition.
- **Unavailable due to retention or permission limitations** indicates an inaccessible source or historical range. A missing date cannot establish zero exposure.

Termination and expiration events bound a relationship when its ID can be matched. Extension and update evidence is retained. A documented end date is not a separately observed termination timestamp. Long-running operation payloads may be opaque. Deleted assignments without an identifiable owning relationship remain in partner audit evidence. A paired successful add and remove for the same user and group establishes a bounded membership interval. Unpaired events and current members do not establish historic intervals. Unknown custom roles require separate review.

## Authorization

The [secure application model](https://learn.microsoft.com/en-us/partner-center/developer/gdap-and-secure-application-model) lists Application Administrator and Cloud Application Administrator for automated App+User consent. Both the relationship and assigned security group must cover the role. The same delegated user needs AdminAgents and eligible group access. That can involve two groups. Independently validate the AdminAgents GUID. Nested users remain evidence for review. A service principal, group membership, current access or a valid collector token cannot prove historical authority, matching application identity, MFA or conditional access.

[Entra built-in permissions](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference) and [tenant-wide consent guidance](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-admin-consent) inform the broader assessment. Global Administrator and Privileged Role Administrator have broad Entra consent rights. Application and Cloud Application Administrator have Microsoft Graph application-permission restrictions. AI Administrator is conservatively flagged with policy verification required. Privileged Authentication Administrator indicates indirect exposure. See the versioned role configuration for IDs and reasons. Eligibility and capability do not establish an API call.

## Activity, correlation and false positives

The Partner Center [documented operation vocabulary](https://learn.microsoft.com/en-us/partner-center/developer/auditing-resources) drives classification. The script retains unfamiliar operation labels. It handles subscription updates, upgrades, trial conversions, related orders, transfers and add-ons. Compare [subscription state](https://learn.microsoft.com/en-us/partner-center/developer/subscription-resources) and [order lines](https://learn.microsoft.com/en-us/partner-center/developer/order-resources) by subscription ID. Missing quantities remain blank. A term change is context for renewal investigation. User-license changes alone do not prove purchased-quantity changes. State transitions, scheduled instructions and auto-renewal are derived labels, not invented API operation names.

One successful administrative audit event is counted once per customer. Multiple subscription lines can show separate quantity movements. Requests without audit outcomes remain attempts. The original source status is retained. Exact linked requests are suppressed in aggregate event totals and remain in evidence sheets. Direct operation IP, correlated request IP and inferred authentication IP remain separate. A templated request's CSP tenant identifier never substitutes for the customer. Evidence with no usable timestamp stays outside time-based counts.

Events are deduplicated by source and record ID, or a SHA-256 digest of the sanitized record when no ID is present. Exact matches require request or correlation ID within tolerance. High requires user plus application or service principal, or principal plus IP. Medium requires actor identity or app plus supporting context. Low indicates only IP or application similarity. Equal-strength ambiguity, contradictory identities, conflicting known customers and out-of-tolerance events remain uncorrelated. Cross-customer IPs, actors and apps are review context. Reused correlation IDs, shared service accounts, proxies and automated tooling can create misleading associations.

Review grants followed by changes, removal of grants or group access, and sequences involving successful sign-in. Customer-tenant grants, app roles, deleted principals, failed requests and source addresses can be invisible from the partner. Check [Entra audit activity names](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) against customer exports. Subscription activity outside GDAP can be legitimate under [reseller authority](https://learn.microsoft.com/en-us/partner-center/customers/gdap-faq). Verify contract, delegated business roles, application logs, IP ownership and change approval with the customer before escalation.

## Scoring and completeness

The operational assessment ranks the work to review. The strict assessment answers whether the evidence is sufficient to issue a forensic classification. Scores measure weighted evidence, not the probability of compromise. A customer can have a high review priority while the forensic classification remains UNKNOWN.

**Shared evidence.** Both calculations use the original `Weights` in `config/risk.json`. The operational score includes supported facts even when other sources are incomplete. Each factor contributes once per customer. Both scores are capped at 100.

| Supported factor | Points |
|---|---:|
| Confirmed privileged assignment overlap | 10 |
| Historical eligible group and verified AdminAgents user overlap | 10 |
| Successful change within proven exposure | 20 |
| Successful customer grant | 30 |
| Same actor grant then successful change within 24 hours | 15 |
| Supported suspicious change or inconsistent application identity | 25 |

The default bands begin at 0 Informational, 10 Low, 30 Medium, 60 High and 85 Critical. High requires a substantiated indicator. Critical requires two independent indicators. Examples include an observed app identity mismatch, consent removal after the linked change and a bounded membership-change sequence supported by sign-in evidence. The time window is configurable. Shared addresses and missing evidence never add points.

### Operational review

The following `OperationalWeights` apply to **Risk Score** only. Changing these values cannot alter a forensic result. Configurations without the section use the defaults below. Supply all three as whole numbers from 0 to 100 when customizing.

| Additional observed activity | Default points | Rule |
|---|---:|---|
| SubscriptionChange | 10 | Successful non-renewal change, including an order, transfer or update. Omitted if a change during confirmed exposure already scores. |
| QuantityMovement | 20 | At least one successful counted line has different known before and after quantities. |
| ConsentReview | 10 | An explicit attempted, failed or indeterminate consent operation needs verification and there is no confirmed grant. |

A non-renewal update with a quantity change earns 30 points and Medium priority in the absence of other factors. Repeated changes do not multiply these points. A routine renewal alone earns 0 points and Informational priority. A renewal can still contribute independently supported facts, such as a changed quantity or a change during confirmed exposure. Total operations, possible overlaps, incomplete logs and unproven membership alone carry no points. Keep checking urgent flags and the linked timeline.

**Evidence Confidence** describes coverage for that customer. **Complete** requires every strict gate to pass. **Partial** means at least one in-period partner activity or supported score factor is present but gaps remain. **Insufficient** means the gates failed and neither is available. Inventory and unconfirmed historical overlap alone are insufficient. Informational or zero points with limited confidence must never be treated as clearance.

The [directory review](#directory-scoring-defaults) can add an operational customer linkage once. Check the sequence ID on sheet 27 before escalating a customer finding.

### Strict forensic classification

Missing essential inventory, relationship visibility, authorization history, consent history, partner audits, Entra sign-in or directory evidence blocks final scoring. No supported two-token operation certifies exhaustive customer consent history, so this version emits UNKNOWN under **Forensic Classification** with a blank **Forensic Score**. The shared weights, thresholds and corroboration gates still apply when evidence is complete. The operational additions are excluded. The summary collection percentage measures completed source categories.
