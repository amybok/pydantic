from src.nfsv4_acl import *
import pytest

# To run, cd back to root dir -> python3 -m pytest

def test_from_spec_correct():
    """Test from spec"""
    spec = "A:f:milton.m@wehi.edu.au:raxtTnNcy"
    assert AccessControlEntry.from_spec(spec) == AccessControlEntry(id="milton.m@wehi.edu.au", types=Types.A, flags=[Flag.f], perms=[Permission.r, Permission.a, Permission.x, Permission.t, Permission.T, Permission.n, Permission.N, Permission.c, Permission.y])
    

def test_to_spec():
    """Test to spec"""
    test = "A:gfi:GROUP@:rx"
    ace = AccessControlEntry(id=PrincipalType.g, perms=[Permission.r, Permission.x], types=Types.A, flags=[Flag.g, Flag.f, Flag.i])
    assert AccessControlEntry.to_spec(ace) == test
    
def test_from_spec_roundtrip():
    """Test getting ace from spec and then to spec again"""
    spec = "A:gfi:user:raxtTnNcy"
    test = AccessControlEntry.from_spec(spec) 
    assert spec == AccessControlEntry.to_spec(test)

def test_owner_principal():
    """Test OWNER@ special principal"""
    spec = "A::OWNER@:rwx"
    ace = AccessControlEntry.from_spec(spec)
    assert ace.id == PrincipalType.o

def test_group_principal():
    """Test GROUP@ special principal"""
    spec = "A:g:GROUP@:rx"
    ace = AccessControlEntry.from_spec(spec)
    assert ace.id == PrincipalType.g

def test_invalid_ace_format_too_few_fields():
    """Test error on malformed ACE with too few fields"""
    spec = "A::OWNER@"  # Missing permissions
    with pytest.raises(ValueError, match="too many values to unpack|not enough values to unpack"):
        AccessControlEntry.from_spec(spec)
        
def test_admin_flag_valid():
    """Test administrative flag valid"""
    ace = AccessControlEntry(id=PrincipalType.g, perms=[Permission.r, Permission.x], types=Types.U, flags=[Flag.g, Flag.f, Flag.F])
    assert ace.types == Types.U and Flag.F in ace.flags

def test_admin_flag_invalid():
    """Test administrative flag invalid"""
    with pytest.raises(ValueError):
        ace = AccessControlEntry(id=PrincipalType.g, perms=[Permission.r, Permission.x], types=Types.A, flags=[Flag.g, Flag.f, Flag.S])