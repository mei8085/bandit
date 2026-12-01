# Modern Python syntax should be handled the same way as its older
# equivalents when looking for hard-coded passwords.

# An annotated assignment behaves like a plain assignment.
# Possible hardcoded password: 'ann_assignment'
password: str = "ann_assignment"

# An annotation without a value is not a credential.
password: str

# Non-credential annotated assignments are ignored.
timeout: int = 30


class Client:
    # Annotated class attributes are still assignments.
    # Possible hardcoded password: 'ann_class_attr'
    password: str = "ann_class_attr"


# Possible hardcoded password: 'plain_default'
def plain(password="plain_default"):
    pass


# Possible hardcoded password: 'annotated_default'
def annotated(password: str = "annotated_default"):
    pass


# Possible hardcoded password: 'pos_only_default'
def positional_only(password="pos_only_default", /):
    pass


# Possible hardcoded password: 'kw_only_default'
def keyword_only(*, password="kw_only_default"):
    pass


# Possible hardcoded password: 'async_default'
async def async_default(password="async_default"):
    pass


# A required keyword-only parameter has no default to report.
def required_kw_only(*, password):
    pass


# Legitimate defaults without credential content are not reported.
def non_credential_defaults(host="localhost", port=8080, timeout=None):
    pass


# Non-string defaults are not reported.
def non_string_defaults(password=None, token=1234):
    pass


# The reported line points at the literal value, not the dict key.
info = {
    "password":
        "dict_value_line",
}

# The reported line points at the literal value, not the statement.
database_password = (
    "assign_value_line"
)

# The reported line points at the literal default value.
def multiline_default(
    user,
    password=(
        "default_value_line"
    ),
):
    pass


def multiline_subscript():
    settings = {}
    settings["password"] = (
        "subscript_value_line"
    )
