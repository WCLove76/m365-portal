"""User profile fields the portal can edit and check (the ones CodeTwo signatures typically use)."""

# (graph property, label)
PROFILE_FIELDS = [
    ("givenName", "First name"),
    ("surname", "Last name"),
    ("jobTitle", "Job title"),
    ("department", "Department"),
    ("companyName", "Company"),
    ("officeLocation", "Office"),
    ("businessPhones", "Office phone"),
    ("mobilePhone", "Mobile phone"),
    ("faxNumber", "Fax"),
    ("streetAddress", "Street address"),
    ("city", "City"),
    ("state", "State"),
    ("postalCode", "ZIP / postal code"),
    ("country", "Country"),
]
FIELD_LABELS = dict(PROFILE_FIELDS)
DEFAULT_REQUIRED = ["jobTitle", "businessPhones", "companyName", "streetAddress", "city", "state", "postalCode"]

USER_SELECT = ",".join([
    "id", "displayName", "userPrincipalName", "mail", "accountEnabled", "userType",
    "usageLocation", "assignedLicenses", "createdDateTime",
    *[f for f, _ in PROFILE_FIELDS],
])


def field_value(user: dict, field: str) -> str:
    v = user.get(field)
    if isinstance(v, list):
        return v[0] if v else ""
    return v or ""


def missing_fields(user: dict, required: list[str]) -> list[str]:
    return [f for f in required if not field_value(user, f).strip()]


def to_graph_patch(form: dict, current: dict) -> dict:
    """Build a PATCH body from submitted form values, only for fields that changed."""
    patch = {}
    for field, _ in PROFILE_FIELDS:
        if field not in form:
            continue
        new = form[field].strip()
        if new == field_value(current, field):
            continue
        if field == "businessPhones":
            patch[field] = [new] if new else []
        else:
            patch[field] = new or None
    return patch


def wrong_values(user: dict, expected: dict[str, str]) -> list[str]:
    """Fields that have a value which doesn't exactly match the tenant's expected value."""
    out = []
    for f, want in expected.items():
        have = field_value(user, f).strip()
        if want and have and have != want:
            out.append(f)
    return out
