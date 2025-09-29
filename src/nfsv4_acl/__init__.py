from pathlib import Path
from pydantic import BaseModel
from typing import Self


class AccessControlEntry(BaseModel):
    """
    Access Control Entry (ACE) representation for NFSv4 ACLs.
    """

    tag: str
    id: str
    perms: str
    type: str
    flags: str

    @classmethod
    def from_spec(cls, spec: str) -> Self:
        """
        Parses an ACE spec string into an AccessControlEntry instance.
        """
        ...

    def to_spec(self) -> str:
        """
        Converts the AccessControlEntry instance back into a spec string.
        """
        ...
