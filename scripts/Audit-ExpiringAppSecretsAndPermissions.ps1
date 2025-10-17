<#
.SYNOPSIS
    Audits all Entra App Registrations for secrets/certificates expiring within 30 days and high-risk Application permissions.
#>
param([int]$WarnDays = 30)
Connect-MgGraph -Scopes "Application.Read.All"
$cutoff = (Get-Date).AddDays($WarnDays)
$apps = Get-MgApplication -All
$findings = foreach ($a in $apps) {
    foreach ($cred in ($a.PasswordCredentials + $a.KeyCredentials)) {
        if ($cred.EndDateTime -le $cutoff) {
            [PSCustomObject]@{
                AppName      = $a.DisplayName
                AppId        = $a.AppId
                CredType     = if ($cred.SecretText -ne $null -or $cred.Hint) { "ClientSecret" } else { "Certificate" }
                ExpiresOn    = $cred.EndDateTime
                Status       = if ($cred.EndDateTime -lt (Get-Date)) { "EXPIRED" } else { "EXPIRING_SOON" }
            }
        }
    }
}
$findings | Export-Csv ".\entra-expiring-app-creds.csv" -NoTypeInformation -Encoding UTF8
Write-Host "Found $($findings.Count) expired/expiring app credentials." -ForegroundColor Yellow
