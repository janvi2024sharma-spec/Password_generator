# Advanced Random Password Generator

An advanced Python project for generating secure random passwords. It includes a Tkinter GUI, a command-line mode, entropy scoring, security rules, clipboard copying, exportable history, and unit tests.

## Features

- Cryptographically secure generation using Python's `secrets` module
- GUI built with Tkinter
- Password length and quantity controls
- Character type selection: lowercase, uppercase, numbers, and symbols
- Ambiguous character removal
- Custom excluded characters
- Required character type rules
- Repeated-neighbor avoidance
- Entropy estimate and strength label
- Clipboard copy support
- CSV and JSON export
- Command-line interface
- Unit tests for the core generator

## Run The GUI

```powershell
cd C:\Users\hii\Downloads\riya\AdvancedPasswordGenerator
python app.py
```

## Run From Command Line

```powershell
cd C:\Users\hii\Downloads\riya\AdvancedPasswordGenerator
python cli.py --length 20 --count 5
```

Example with custom rules:

```powershell
python cli.py --length 24 --count 3 --no-symbols --exclude abc123
```

## Run Tests

```powershell
cd C:\Users\hii\Downloads\riya\AdvancedPasswordGenerator
python -m unittest discover -s tests
```

## Project Structure

```text
AdvancedPasswordGenerator/
  app.py
  cli.py
  password_core.py
  README.md
  tests/
    test_password_core.py
```

## Why This Is Advanced

The project separates core logic from the interface, uses secure randomness, validates user input, estimates password strength, supports multiple workflows, and includes tests. That makes it more complete than a basic password generator script.
