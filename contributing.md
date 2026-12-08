Contributing
============
Contributions of any kind (bug fixes, new features...) are welcome!
This project may not be perfect and may be lacking in some areas.


Reporting bugs
--------------
- Found a security vulnerability? Please **do not** open a public issue —
see [SECURITY.md](SECURITY.md) for how to report it privately.

- Ensure the bug was not already reported by searching on GitHub under
[Issues][githubissues].

- If you're unable to find an open issue addressing the problem,
[open a new one][githubnewissue]. Be sure to include a **title and clear description**,
as much relevant information as possible, and a **code sample** or an **executable test case**
demonstrating the expected behaviour that is not occurring.


Writing a patch
---------------
- Open a new GitHub pull request with the patch.

- Ensure the PR description clearly describes the problem and solution.
Include the relevant issue number if applicable.

- Run the relevant tests, builds, and lint checks documented by this project.

- When you feel that a code quality rule is not applicable, make sure the
warning suppression is as strict as possible so it does not suppress other rules.

- Please ensure your merge request aligns to existing coding style and naming conventions for consistency.


Dependency updates
------------------
- Dependabot pull requests, including major updates, are eligible for squash
auto-merge after the complete CI workflow succeeds. The auto-merge workflow
verifies the PR author, repository, target branch, and current head commit;
new commits must pass CI again. Other authors' pull requests are excluded.
- The repository's **Allow auto-merge** setting must be enabled. Required checks
and reviews still apply. The workflow runs from the default branch and does not
check out pull-request code. Container releases remain tied to version tags.


Cosmetic changes
----------------
- Changes that are cosmetic in nature and do not add anything substantial to the stability,
functionality, or testability will generally not be accepted.


New features
------------

- Suggest substantial changes before writing code.
This allows maintainers to avoid duplicated or conflicting work.


Questions
---------

- Ask questions by opening a [GitHub issue][githubnewissue].
We will endeavour to answer, but please excuse us if we don't.
Support is dependent on maintainer availability.


Documentation
-------------

- Robin Tools usage documentation is provided in this project's README and [doc/](doc/) directory.

- If you feel that certain areas are lacking and wish to contribute please follow the
**writing a patch** instructions.


Thank you
---------

Thank you for showing interest in Robin Tools!
Vlad Marian

[githubissues]: https://github.com/transilvlad/robin-tools/issues
[githubnewissue]: https://github.com/transilvlad/robin-tools/issues/new
