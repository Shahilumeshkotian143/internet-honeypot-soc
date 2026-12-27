"""Build tooling for the hpsoc VirtualBox lab.

Every function here only *describes* work: VBoxManage argument lists, rendered
config files, verification verdicts. Nothing in this package starts a process.
The only code path that runs commands is ``infra/build.py run ... --execute``.
"""
