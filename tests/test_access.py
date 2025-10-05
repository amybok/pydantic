from src.nfsv4_acl import *

ace_list = AccessControlList(accessControlEntries=[AccessControlEntry(id=PrincipalType.g, perms=[Permission.r], types=Types.A, flags=[Flag.g, Flag.d]),AccessControlEntry(id="milton.m@wehi.edu.au", types=Types.A, flags=[Flag.f], perms=[Permission.r, Permission.a, Permission.x, Permission.t, Permission.T, Permission.n, Permission.N, Permission.c, Permission.y]), AccessControlEntry(id=PrincipalType.e, perms=[Permission.r], types=Types.D, flags=[Flag.g, Flag.d])])

def test_access_true():
    username = "milton.m@wehi.edu.au"
    operation = "r"
    assert ace_list.access(username=username, operation=operation) == True
    

def test_access_no_username_found():
    username = "EVERYONE@"
    operation = "x"
    assert ace_list.access(username=username, operation=operation) == False
    
def test_access_no_permission_granted():
    username = "GROUP@"
    operation = "x"
    assert ace_list.access(username=username, operation=operation) == False

def test_access_deny_type():
    username = "EVERYONE@"
    operation = "d"
    assert ace_list.access(username=username, operation=operation) == False
    