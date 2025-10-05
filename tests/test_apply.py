from src.nfsv4_acl import *

# To run, cd back to root dir -> python3 -m pytest

def test_apply(mocker):
    """
    Test applying current ACL into an exisiting file
    """
    
    test_list = AccessControlList(accessControlEntries=[AccessControlEntry(id=PrincipalType.g, perms=[Permission.r, Permission.x], types=Types.A, flags=[Flag.g, Flag.d]),AccessControlEntry(id="milton.m@wehi.edu.au", types=Types.A, flags=[Flag.f], perms=[Permission.r, Permission.a, Permission.x, Permission.t, Permission.T, Permission.n, Permission.N, Permission.c, Permission.y])])
    
    # Mocking file and patch path and io operations
    mock_file = mocker.mock_open()
    mocker.patch("pathlib.Path.exists", return_value=True)
    mocker.patch('pathlib.Path.open', mock_file)
    test_filename = "test_acl.txt"

    
    test_list.apply(test_filename)
    
    # Get the handle that was written to
    handle = mock_file()
    
    # Get all write calls
    write_calls = handle.write.call_args_list
    
    # Combine all written content
    written_content = ''.join(str(call[0][0]) for call in write_calls)
    print(f"Written content: '{written_content}'")  # Debug
    
    # Assert
    assert "A:gd:GROUP@:rx\nA:f:milton.m@wehi.edu.au:raxtTnNcy" in written_content