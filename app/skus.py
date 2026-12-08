"""Friendly names for common license SKUs. Unknown SKUs fall back to their part number."""

FRIENDLY = {
    "O365_BUSINESS_ESSENTIALS": "Microsoft 365 Business Basic",
    "O365_BUSINESS_PREMIUM": "Microsoft 365 Business Standard",
    "SPB": "Microsoft 365 Business Premium",
    "O365_BUSINESS": "Microsoft 365 Apps for business",
    "OFFICESUBSCRIPTION": "Microsoft 365 Apps for enterprise",
    "STANDARDPACK": "Office 365 E1",
    "ENTERPRISEPACK": "Office 365 E3",
    "ENTERPRISEPREMIUM": "Office 365 E5",
    "SPE_E3": "Microsoft 365 E3",
    "SPE_E5": "Microsoft 365 E5",
    "SPE_F1": "Microsoft 365 F3",
    "M365_F1": "Microsoft 365 F1",
    "DESKLESSPACK": "Office 365 F3",
    "EXCHANGESTANDARD": "Exchange Online (Plan 1)",
    "EXCHANGEENTERPRISE": "Exchange Online (Plan 2)",
    "EXCHANGEDESKLESS": "Exchange Online Kiosk",
    "EXCHANGEARCHIVE_ADDON": "Exchange Online Archiving",
    "AAD_PREMIUM": "Microsoft Entra ID P1",
    "AAD_PREMIUM_P2": "Microsoft Entra ID P2",
    "EMS": "Enterprise Mobility + Security E3",
    "INTUNE_A": "Microsoft Intune Plan 1",
    "MCOEV": "Teams Phone Standard",
    "MCOPSTN1": "Teams Domestic Calling Plan",
    "MCOMEETADV": "Teams Audio Conferencing",
    "Microsoft_Teams_Premium": "Teams Premium",
    "Microsoft_Teams_Exploratory_Dept": "Teams Exploratory",
    "TEAMS_EXPLORATORY": "Teams Exploratory",
    "POWER_BI_STANDARD": "Power BI (free)",
    "POWER_BI_PRO": "Power BI Pro",
    "FLOW_FREE": "Power Automate Free",
    "POWERAPPS_DEV": "Power Apps Developer",
    "PROJECTPROFESSIONAL": "Project Plan 3",
    "VISIOCLIENT": "Visio Plan 2",
    "ATP_ENTERPRISE": "Defender for Office 365 (Plan 1)",
    "Microsoft_365_Copilot": "Microsoft 365 Copilot",
    "WINDOWS_STORE": "Windows Store for Business",
}


def friendly(part_number: str) -> str:
    return FRIENDLY.get(part_number, part_number)
