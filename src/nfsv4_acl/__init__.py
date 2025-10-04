from pathlib import Path
from pydantic import BaseModel, field_validator, model_validator
from typing import Self
from enum import Enum, IntEnum
from typing import Optional, Union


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

class Flag(Enum):
    """
    Inheritance ACE flags - can be used in any directory ACE
    """
    g = "group"
    d = "directory-inherit"
    """directory-inherit - newly-created subdirectories will inherit the ACE."""
    
    f = "file-inherit"
    """file-inherit - newly-created files will inherit the ACE, minus its inheritance flags. Newly-created subdirectories will inherit the ACE; if directory-inherit is not also specified in the parent ACE, inherit-only will be added to the inherited ACE."""
    
    n = "no-propagate-inherit"
    """no-propagate-inherit - newly-created subdirectories will inherit the ACE, minus its inheritance flags."""
    
    i = "inherit-only"
    """inherit-only - the ACE is not considered in permissions checks, but it is heritable; however, the inherit-only flag is stripped from inherited ACEs."""
    
    S = "successful-access"
    F = "failed-access"

# class ParsedFlags(BaseModel):
#     """
#     Structured representation of ACE flags
#     """
#     is_group: bool = False
#     inheritance: Optional[list[_inheritance_flags]] = None
#     administrative: Optional[list[_administrative_flags]] = None
    
#     @classmethod
#     def from_string(cls, flags_str: str) -> "ParsedFlags":
#         """Parse a flags string like 'gdi' into structured format"""
#         is_group = 'g' in flags_str
        
#         inheritance = []
#         for flag in _inheritance_flags:
#             if flag.name in flags_str:
#                 inheritance.append(flag)
        
#         administrative = []
#         for flag in _administrative_flags:
#             if flag.name in flags_str:
#                 administrative.append(flag)
        
#         return cls(
#             is_group=is_group,
#             inheritance=inheritance if inheritance else None,
#             administrative=administrative if administrative else None
#         )
        
#     def to_string(self) -> str:
#         """Convert back to flags string format"""
#         result = ""
#         if self.is_group:
#             result += "g"
#         if self.inheritance:
#             result += "".join(flag.name for flag in self.inheritance)
#         if self.administrative:
#             result += "".join(flag.name for flag in self.administrative)
#         return result
    
class Permission(Enum):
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
    
class ParsedPermissions(BaseModel):
    """
    Structured representation of permissions
    """
    permissions: list[Permission]
    
    @classmethod
    def from_string(cls, perms_str: str) -> "ParsedPermissions":
        """Parse a permission string like 'rwx' into structured format"""
        perms = []
        for char in perms_str:
            try:
                perms.append(Permission[char])
            except KeyError:
                raise ValueError(f"Invalid permission character: {char}")
        return cls(permissions=perms)
    
    def to_string(self) -> str:
        """Convert back to permission string format"""
        return "".join(perm.name for perm in self.permissions)
    
    
class PrincipalType(Enum):
    o = "OWNER@"
    g = "GROUP@"
    e = "EVERYONE@"

class AccessControlEntry(BaseModel):
    """
    Access Control Entry (ACE) representation for NFSv4 ACLs.
    """

    tag: str
    id: Union[str | PrincipalType]
    perms: list[Permission]
    types: Types
    flags: Optional[list[Flag]] = None
    # flags_parsed: Optional[ParsedFlags] = None
    
    @model_validator(mode='after')
    def validate_group(self):
        if self.id == PrincipalType.g:
            if self.flags == None or Flag.g not in self.flags:
                raise ValueError("Group flag must be set when the principal is a group")
            
        return self
        
    
    # Validate all flags characters in flags string
    # @field_validator('flags')
    # @classmethod
    # def validate_flags(cls, v: str) -> str:
    #     # Validate the raw string
    #     valid_chars = {'g', 'd', 'f', 'i', 'n', 's'}
    #     for char in v:
    #         if char not in valid_chars:
    #             raise ValueError(f"Invalid flag character: {char}")
    #     return v
    
    
    # @model_validator(mode='after')
    # def parse_flags(self) -> 'AccessControlEntry':
    #     """Automatically parse flags after model creation"""
    #     if self.flags:
    #         self.flags_parsed = ParsedFlags.from_string(self.flags)
    #     return self
    
    
    # @field_validator('perms')
    # @classmethod
    # def validate_perms(cls, v: str) -> str:
    #     # Validate the raw string
    #     valid_chars = {}
    #     for char in v:
    #         if char not in valid_chars:
    #             raise ValueError(f"Invalid permission character: {char}")
    #     return v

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

try:
    ace_test = AccessControlEntry(tag="stuff", id=PrincipalType.g, perms=[Permission.r, Permission.x], types=Types.A, flags=[Flag.g, Flag.d])
    print(ace_test)

except Exception as e:
    print(e)

#print(ParsedFlags.from_string("gfi"))