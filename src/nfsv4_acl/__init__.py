from pathlib import Path
from pydantic import BaseModel
from typing import Self
from enum import Enum, IntEnum


class Types(Enum):
    """
    Types of Access Control Entry
    """
    A = "allow"
    """Allow - allow principal to perform actions requiring permissions."""
    
    D = "deny"
    """Deny - prevent principal from performing actions requiring permissions."""
    
    U = "audit"
    """Audit - log any attempted access by principal which requires permissions."""
    
    L = "alarm"
    """Alarm - generate a system alarm at any attempted access by principal which requires permissions."""

class _inheritance_flags(Enum):
    """
    Inheritance ACE flags - can be used in any directory ACE
    """
    d = "directory-inherit"
    """directory-inherit - newly-created subdirectories will inherit the ACE."""
    
    f = "file-inherit"
    """file-inherit - newly-created files will inherit the ACE, minus its inheritance flags. Newly-created subdirectories will inherit the ACE; if directory-inherit is not also specified in the parent ACE, inherit-only will be added to the inherited ACE."""
    
    n = "no-propagate-inherit"
    """no-propagate-inherit - newly-created subdirectories will inherit the ACE, minus its inheritance flags."""
    
    i = "inherit-only"
    """inherit-only - the ACE is not considered in permissions checks, but it is heritable; however, the inherit-only flag is stripped from inherited ACEs."""
    

class _administrative_flags(Enum):
    """
    Administrative ACE flags - can be used in Audit and Alarm ACEs
    """
    s = "successful-access"
    f = "failed-access"

class Flags:
    """
    ACE flags
    """
    g = "group"
    """Group flag - can be used in any ACE, indicates that principal represents a group instead of a user."""
    
    i = _inheritance_flags 
    
    a = _administrative_flags

class Permision(Enum):
    r = "read-data"
    w = "write-data"
    a = "append-data"
    x = "execute"
    d = "delete"
    D = "delete-child"
    t = "read-attributes"
    T = "write-attributes"
    n = "read-named-attributes"
    N = "write-named-attributes"
    c = "read-ACL"
    C = "write-ACL"
    o = "write-owner"
    y = "synchronize"
    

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


print(types.__doc__)