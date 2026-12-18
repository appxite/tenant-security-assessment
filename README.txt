TENANT SECURITY ASSESSMENT
Quick start
==============================================================================

This tool reads the sign-in, audit and partner records of your Microsoft
tenant with your own Microsoft sign-in and writes one Excel report on this
computer. It only reads. Nothing is changed in the tenant and nothing is
uploaded. VERSION.txt names the version of this package.


1. WHAT YOU NEED

  A Windows computer (tested on Windows 11) with
    - PowerShell 7, 64-bit     winget install --id Microsoft.PowerShell
    - Azure CLI                winget install --id Microsoft.AzureCLI
    - Microsoft Excel, to read the report

  A work account of the tenant that you assess
    - with a role that can read sign-in and audit logs, for example
      Security Reader, Reports Reader or Global Reader
    - for a CSP partner assessment: with access to Partner Center and with
      multi-factor authentication (MFA)

  The tool checks the software when it starts and says what is missing.


2. START

  1. Save the zip file to this computer. If its publisher gave you a SHA-256
     value, compare it first. In PowerShell:  Get-FileHash <path of the zip>
  2. Right-click the zip, choose Properties, tick Unblock if that box is
     shown, and choose OK. Then right-click the zip and choose Extract All.
  3. Open the extracted folder and double-click Start-Assessment.cmd.
  4. Answer four questions: what to assess, which tenant, which period and
     where to save the report. Enter accepts the value in [brackets].
  5. Type S to start. A Microsoft sign-in window or browser tab opens.
     Choose your work account of that tenant and complete MFA if asked.
  6. Wait for "Finished". The tool shows where the report is and offers to
     open it. Large tenants and partners with many customers take longer.


3. THE SIGN-IN

  - You sign in yourself, in a Microsoft window. The tool never sees your
    password. It accepts no access tokens, app secrets, certificates or
    device codes, and it cannot run unattended.
  - It keeps the sign-in in a private temporary folder and deletes that
    folder when the run ends. An Azure CLI sign-in that you already have on
    this computer is neither used nor changed.
  - If Windows offers to use the account for all apps on this device,
    choose "No, sign in to this app only".
  - If no window appears, look behind the console window. Press Esc to stop
    waiting, then choose B to sign in through the web browser.


4. THE REPORT

  One Excel file (.xlsx) in a new subfolder of the folder you chose. The
  default is TenantAssessments in your user folder. Start on the sheet
  01_ExecutiveSummary. For a partner assessment continue with
  02_CustomerRisk. docs\METHODOLOGY.md explains the sheets and the scores.

  PARTIAL in the file name is normal:
    - Sign-in logs need Microsoft Entra ID P1 or P2. Without that license
      the sign-in sheets stay empty. The audit sheets are still filled.
    - A partner report is always PARTIAL, because Microsoft offers no way
      to read the complete consent history of customers.
  The sheets 16_EvidenceCoverage and 17_CollectionErrors list what was read
  and what was not.

  The report and the run folder next to it contain names, e-mail addresses,
  IP addresses and activity. Keep them in a private folder, share them with
  authorized reviewers only and delete what you no longer need.


5. IF SOMETHING GOES WRONG

  "PowerShell 7 is required" or "MISSING  Azure CLI"
      Install it with the command shown, close the window and start again.

  "The package is incomplete" or "This copy of the package ... was changed"
      Extract the whole zip again. Do not start the file inside the zip.

  Windows does not run the file, or PowerShell says that scripts are
  disabled or not digitally signed
      Unblock the zip as in step 2 and extract it again. If your
      organization allows signed scripts only, ask the publisher of this
      package for a signed copy.

  "PowerShell is restricted on this computer"
      Use another computer, or ask your IT administrator to allow the
      package.

  No sign-in window
      Look behind the console window. Press Esc, then choose B.

  "That account does not belong to tenant ..."
      Choose R and sign in with an account of the tenant that you typed.

  "Azure CLI could not obtain the Partner Center token"
      The account has no Partner Center access or no MFA. Use another
      account, or choose T to assess the tenant alone.

  "The assessment did not finish"
      Choose R. What was collected is kept, and the run continues there.

  A proxy or firewall blocks the run
      Allow login.microsoftonline.com, graph.microsoft.com,
      management.azure.com and, for a partner assessment,
      api.partnercenter.microsoft.com. Azure CLI also looks up its own
      latest version at raw.githubusercontent.com. The assessment does not
      depend on that lookup.

  docs\REFERENCE.md describes every option, the command line, how to
  continue an interrupted run and how the evidence is stored.
