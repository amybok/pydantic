from pathlib import Path
from pydantic import BaseModel, field_validator, model_validator
from typing import Self
from enum import Enum, IntEnum
from typing import Optional, Union
import os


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

class ParsedFlags(BaseModel):
    """
    Structured representation of ACE flags
    """
    flags_list: Optional[list[Flag]] = None
    
    @classmethod
    def from_string(cls, flags_str: str) -> "ParsedFlags":
        """Parse a flags string like 'gdi' into structured format"""
        
        flags_list = []
        
        # For each flag character, check if it is a valid enum and append to list of flag enums
        for char in flags_str:
            try:
                flags_list.append(Flag[char])
            except KeyError:
                raise ValueError(f"Invalid flag character: {char}")
                
        return flags_list
    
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
        
        # For each permission character, check if it is a valid enum and append to list of permission enums
        for char in perms_str:
            try:
                perms.append(Permission[char])
            except KeyError:
                raise ValueError(f"Invalid permission character: {char}")
        return perms
    
    
class PrincipalType(Enum):
    o = "OWNER@"
    g = "GROUP@"
    e = "EVERYONE@"
    

class AccessControlEntry(BaseModel):
    """
    Access Control Entry (ACE) representation for NFSv4 ACLs.
    """

    # Fields following specified format in https://linux.die.net/man/5/nfs4_acl
    id: Union[str | PrincipalType]
    perms: list[Permission]
    types: Types
    flags: Optional[list[Flag]] = None
    
    @model_validator(mode='after')
    # Ensure that GROUP@ principal always come with g flag
    def validate_group(self):
        if self.id == PrincipalType.g:
            if self.flags == None or Flag.g not in self.flags:
                raise ValueError("Group flag must be set when the principal is a group")
            
        return self

    # Ensure that successful-access and failed-access used only with Audit and Alarm ACL types
    @model_validator(mode='after')
    def validate_administrative_flag(self):
        if Flag.S in self.flags or Flag.F in self.flags:
            if self.types not in [Types.L, Types.U]:
                raise ValueError(f"{Flag.S.value} and {Flag.F.value} flags used only with Audit and Alarm ACL types")
        return self

    @classmethod
    def from_spec(cls, spec: str) -> Self:
        """
        Parses an ACE spec string into an AccessControlEntry instance.
        """
        # Split ACE fields from spec string
        type_char, flags_str, principal, perms_str = spec.split(":")
        
        # Parse permissions and flags into enum list
        perms_list = ParsedPermissions.from_string(perms_str)
        
        flags_list = ParsedFlags.from_string(flags_str)
        
        # Set principal to enum if a special principal type is used
        if principal in PrincipalType:
            principal = PrincipalType(principal)
        
        return AccessControlEntry(types=Types[type_char],flags=flags_list, id=principal, perms=perms_list)
        

    def to_spec(self) -> str:
        """
        Converts the AccessControlEntry instance back into a spec string.
        """
        
        # Get ACE type from getting enum name 
        type_char = self.types.name
        
        # Check if the principal is a special principal type or username
        if self.id in PrincipalType:
            principal = self.id.value
        
        else:
            principal = self.id
        
        # Get flags characters and form a flags string
        flags_str = ""
        for flag in self.flags:
            flags_str += flag.name
            
        # Get permissions characters and form a permissions string
        perms_str = ""
        for perm in self.perms:
            perms_str += perm.name
        
        # Return ace spec as a string
        return type_char+":"+flags_str+":"+principal+":"+perms_str

class AccessControlList(BaseModel):
    """
    List of AccessControlEntries
    """
    accessControlEntries: Optional[list[AccessControlEntry]]
    
    def access(self, username, operation) -> bool:
        """
        Check if a user is allowed to perform an operation on a file with the current ACL
        """
        
        
        for ace in self.accessControlEntries:
            
            # Check if username or principal type exists in ACL
            if ace.id == username:
                
                # Check if permission is granted for operation
                for perm in ace.perms:
                    if operation == perm.name:
                        return True
                
                return False
        return False
    
    def apply(self, acl_file):
        """
        Take a file path and replaces the existing ACL with the ACL described by the current class instance
        """
        
        p = Path(acl_file)
        
        # Validate file exists
        if not p.exists():
            raise FileNotFoundError(f"File not found: {acl_file}")
        
        temp_list = []
        
        # Write each ACE to spec
        for ace in self.accessControlEntries:
            temp_list.append(AccessControlEntry.to_spec(ace))
        
        # Write ACL to file
        with p.open(mode="w") as file:
            file.write("\n".join(temp_list))
        file.close()
        

test_list = AccessControlList(accessControlEntries=[AccessControlEntry(id=PrincipalType.g, perms=[Permission.r, Permission.x], types=Types.A, flags=[Flag.g, Flag.d]),AccessControlEntry(id="milton.m@wehi.edu.au", types=Types.A, flags=[Flag.f], perms=[Permission.r, Permission.a, Permission.x, Permission.t, Permission.T, Permission.n, Permission.N, Permission.c, Permission.y])])



#print(test_list.access("milton.m@wehi.edu.au", "r"))

# print("test apply")
#test_list.apply(acl_file="mock_acl.txt")