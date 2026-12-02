"""`uv run python -m ping ...` runs the command-line interface."""
from ping import util
from ping.cli import main

util.utf8_stdio()
raise SystemExit(main())
