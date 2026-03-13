# PasswordPredictor

A small Python password strength checker with both a desktop GUI and a CLI.

## What it does

- Scores a password from 0 to 100
- Labels it from `Very Weak` to `Very Strong`
- Flags common patterns like `1234`, `qwerty`, repeated characters, and year-like dates
- Prints suggestions for improving the password

## Run it

```bash
python main.py
```

Running `python main.py` now opens the desktop app by default.

To force terminal mode:

```bash
python main.py --cli
```

To open the GUI explicitly:

```bash
python main.py --gui
```

You can also analyze a password directly from the command line:

```bash
python main.py --password "P@ssword123!"
```

For JSON output:

```bash
python main.py --password "P@ssword123!" --json
```

## Notes

This is a local heuristic checker, not a real password cracking or prediction tool. The entropy value is only a rough estimate.

The desktop app uses Tkinter, which is included with most standard Python installs.
