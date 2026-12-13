# Agent tools

Start with the tool router and named runner check in `src/main.rs`. Keep tools scoped to an authenticated runner and distinguish test outcome from cleanup.

Keep `cells-core` beside this checkout. Use `./check fast` while iterating and `./check` before handoff.

Exercise discovery with and without execution features. Leave live launchers, runner credentials and one-use journals untouched.
