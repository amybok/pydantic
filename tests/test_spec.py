from src.nfsv4_acl import *

def test_from_spec():
    spec = "A:f:milton.m@wehi.edu.au:raxtTnNcy"
    assert AccessControlEntry.from_spec(spec) == AccessControlEntry(id="milton.m@wehi.edu.au", types=Types.A, flags=[Flag.f], perms=[Permission.r, Permission.a, Permission.x, Permission.t, Permission.T, Permission.n, Permission.N, Permission.c, Permission.y])
    

def test_to_spec():
    test = "A:gfi:GROUP@:rx"
    ace = AccessControlEntry(id=PrincipalType.g, perms=[Permission.r, Permission.x], types=Types.A, flags=[Flag.g, Flag.f, Flag.i])
    assert AccessControlEntry.to_spec(ace) == test
    