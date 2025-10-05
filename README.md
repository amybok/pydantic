# NFSv4 ACLs

## Acknowledgement
I acknowledge the use of Claude [claude.ai] and Google AI Overview to help with the design decisions for class attributes, brainstorming/debugging of unit tests, and for understanding pydantic and pytest/pytest-mock  syntax and usage.
Claude and Google AI Overview helped me understand the trade-off between different design choices for flag fields, corrected overlooked syntax issues, and implemented mocking of file system IO for the apply method unit test.
Some of the issues I encountered while using AI to assist with coding were when the AI used context outside of the current code as it looked up NSFv4 tools, suggesting overcomplicated and overlapping code blocks. 

## Introduction

Access control lists, or ACLs for short are a mechanism for controlling permissions.
In the context of files, an ACL defines who can access which files, and what they can do with those files.

One type of ACL is used by the NFSv4 filesystem.
This extends the standard linux permissions model, which cannot control access as precisely.
For example, NFSv4 ACLs can enforce that users are allowed to create new files in a certain directory, but not delete them.

Under this system, the ACL is made up of one or more access control entries (ACEs).
One ACE can be represented as a textual "specification" like this:
```
A:f:milton.m@wehi.edu.au:raxtTnNcy
```

You can find more information about NFSv4 ACLs in the following manual pages:
- [`nfs4_acl`](https://linux.die.net/man/5/nfs4_acl)
- [`nfs4_getfacl`](https://linux.die.net/man/1/nfs4_getfacl)
- [`nfs4_setfacl`](https://linux.die.net/man/1/nfs4_setfacl)

If you have any difficulty accessing these pages, HTML copies of these have been included in the [`man/`](man) directory.

In this task you will work with Pydantic models to validate and process NFSv4 ACLs.
The initial code is located in [`src/nfsv4_acl/__init__.py`](src/nfsv4_acl/__init__.py).

## Task Requirements

Complete as many of the following tasks as you can.

You may use anything from the Python standard library or from the existing dependencies defined in [`pyproject.toml`](pyproject.toml) in these tasks.

**Please use `git`, and commit once for each task at least**.
Make sure your changes are pushed to this repository on GitHub, as this is where we will assess your work.

If you are given an interview, we will ask you for more detail about your implementation.

You are allowed to use AI, but you still need to be able to answer questions about the design and your decisions, along with how you used AI.
Additionally, if you do, you must add an acknowledgement section to the end of the readme, explaining how you used AI, the benefits of it, and any issues you faced in using it.

## Task - Enumerations

NFSv4 ACLs have a number of types such as permissions that are limited to a small number of options (read, write, append etc).
For each of these, create a Python `Enum`, documenting each class appropriately.

## Task - Validation

`AccessControlEntry` is a Pydantic class that represents a single ACE.
However, all of its fields are defined as `str`.
Using your understanding of ACEs, your new `Enum` classes, and using [standard Python types](https://docs.pydantic.dev/latest/api/standard_library_types/), define more accurate types for this class.

## Task - Conversion

In the `AccessControlEntry` we have defined `from_spec` and `to_spec`.
Implement these methods by replacing the `...` with your own code.

## Task  - Tests

Using the `pytest` or `unittest`, write at least one test for your `from_spec` and `to_spec` methods within [`tests/test_spec.py`](tests/test_spec.py).
They should verify that the conversion between the string format and the `AccessControlEntry` class was performed correctly.

## Task - List

Write a new Pydantic model (a class) called `AccessControlList`, which describes an entire ACL.
Define its fields accordingly, and document the class.

## Task - Access

Write a new method on `AccessControlList` called `access`.
This should take a username and an operation type, and return `True` if the user would be allowed to perform that operation on a file with this ACL.
Write at least one test for your method, and put it in [`tests/test_access.py`](tests/test_access.py).

## Task - Apply

Write an `apply` method for `AccessControlList` which takes a file path and replaces the existing ACL with the ACL described by the current class instance.

### Optional Extension

Write one or more tests for your `apply` method inside [`tests/test_apply.py`](tests/test_apply.py).
You will have to think about how to handle the fact that the NFSv4 ACL tools are likely not installed on your computer, nor will they be compatible with your filesystem.
