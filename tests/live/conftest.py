"""tests/live holds scripts that need real hardware, containers or the network (see their docstrings). pytest must not collect or import them."""
collect_ignore_glob = ["*.py", "board/*.py"]
