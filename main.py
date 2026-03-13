from __future__ import annotations

import argparse
import getpass
import json
import math
import re
import secrets
import string
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


COMMON_PASSWORDS = {
    "123456",
    "123456789",
    "12345678",
    "password",
    "password1",
    "qwerty",
    "abc123",
    "admin",
    "welcome",
    "letmein",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
}

COMMON_FRAGMENTS = {
    "password",
    "qwerty",
    "admin",
    "welcome",
    "letmein",
    "login",
    "user",
    "secret",
}

KNOWN_SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


@dataclass
class PasswordReport:
    password_length: int
    score: int
    rating: str
    entropy_bits: float
    issues: List[str]
    suggestions: List[str]
    detected_patterns: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "password_length": self.password_length,
            "score": self.score,
            "rating": self.rating,
            "entropy_bits": round(self.entropy_bits, 1),
            "issues": self.issues,
            "suggestions": self.suggestions,
            "detected_patterns": self.detected_patterns,
        }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Estimate how easy a password is to guess."
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--gui",
        action="store_true",
        help="Launch the desktop interface.",
    )
    mode_group.add_argument(
        "--cli",
        action="store_true",
        help="Force terminal mode instead of opening the desktop interface.",
    )
    parser.add_argument(
        "-p",
        "--password",
        help="Password to evaluate. If omitted, you will be prompted securely.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the analysis as JSON.",
    )
    return parser


def prompt_for_password(cli_password: Optional[str]) -> str:
    if cli_password is not None:
        return cli_password
    return getpass.getpass("Enter a password to evaluate: ")


def detect_sequence(password: str) -> bool:
    normalized = password.lower()
    for start in range(len(normalized) - 3):
        chunk = normalized[start : start + 4]
        if not chunk.isalnum():
            continue
        for sequence in KNOWN_SEQUENCES:
            if chunk in sequence or chunk in sequence[::-1]:
                return True
    return False


def estimate_entropy_bits(password: str) -> float:
    pool_size = 0
    if any(char.islower() for char in password):
        pool_size += 26
    if any(char.isupper() for char in password):
        pool_size += 26
    if any(char.isdigit() for char in password):
        pool_size += 10
    if any(not char.isalnum() for char in password):
        pool_size += 33

    if pool_size == 0 or not password:
        return 0.0
    return len(password) * math.log2(pool_size)


def rate_score(score: int) -> str:
    if score < 30:
        return "Very Weak"
    if score < 50:
        return "Weak"
    if score < 70:
        return "Moderate"
    if score < 85:
        return "Strong"
    return "Very Strong"


def analyze_password(password: str) -> PasswordReport:
    normalized = password.lower()
    length = len(password)

    has_lower = any(char.islower() for char in password)
    has_upper = any(char.isupper() for char in password)
    has_digit = any(char.isdigit() for char in password)
    has_symbol = any(not char.isalnum() for char in password)
    category_count = sum((has_lower, has_upper, has_digit, has_symbol))

    unique_ratio = len(set(password)) / length if length else 0.0
    is_common_password = normalized in COMMON_PASSWORDS
    has_common_fragment = any(fragment in normalized for fragment in COMMON_FRAGMENTS)
    has_sequence = detect_sequence(password)
    has_repeat_run = bool(re.search(r"(.)\1{2,}", password))
    has_year_pattern = bool(re.search(r"(19|20)\d{2}", password))

    score = 0
    score += min(length, 20) * 2
    score += category_count * 10
    score += round(unique_ratio * 10)

    if length >= 16:
        score += 10
    elif length >= 12:
        score += 5

    if length < 8:
        score -= 25
    elif length < 12:
        score -= 10

    if is_common_password:
        score -= 60
    elif has_common_fragment:
        score -= 20

    if has_sequence:
        score -= 15
    if has_repeat_run:
        score -= 10
    if has_year_pattern:
        score -= 8

    score = max(0, min(100, score))

    issues: List[str] = []
    suggestions: List[str] = []
    detected_patterns: List[str] = []

    if length < 12:
        issues.append("Password is shorter than 12 characters.")
        suggestions.append("Use at least 12 characters.")

    if category_count < 3:
        issues.append("Password uses too few character types.")
        suggestions.append("Mix uppercase, lowercase, digits, and symbols.")

    if unique_ratio < 0.6 and length > 0:
        issues.append("Password repeats characters too often.")
        suggestions.append("Increase character variety and avoid repeated chunks.")

    if is_common_password:
        issues.append("Password exactly matches a very common password.")
        detected_patterns.append("common password")
        suggestions.append("Avoid passwords that appear in common password lists.")
    elif has_common_fragment:
        issues.append("Password contains a common word or fragment.")
        detected_patterns.append("common fragment")
        suggestions.append("Remove obvious words like 'password' or 'admin'.")

    if has_sequence:
        issues.append("Password contains a predictable sequence.")
        detected_patterns.append("predictable sequence")
        suggestions.append("Avoid sequences like '1234', 'abcd', or keyboard patterns.")

    if has_repeat_run:
        issues.append("Password contains repeated characters.")
        detected_patterns.append("repeated characters")
        suggestions.append("Avoid repeated characters like 'aaa' or '111'.")

    if has_year_pattern:
        issues.append("Password contains a year-like pattern.")
        detected_patterns.append("year pattern")
        suggestions.append("Avoid dates and years that are easy to guess.")

    if not suggestions and score >= 70:
        suggestions.append("Keep it unique for each account and store it in a password manager.")

    deduped_suggestions = list(dict.fromkeys(suggestions))
    rating = rate_score(score)

    return PasswordReport(
        password_length=length,
        score=score,
        rating=rating,
        entropy_bits=estimate_entropy_bits(password),
        issues=issues,
        suggestions=deduped_suggestions,
        detected_patterns=detected_patterns,
    )


def format_report(report: PasswordReport) -> str:
    lines = [
        f"Score: {report.score}/100 ({report.rating})",
        f"Length: {report.password_length}",
        f"Estimated entropy: {report.entropy_bits:.1f} bits (rough estimate)",
    ]

    if report.detected_patterns:
        lines.append(f"Detected patterns: {', '.join(report.detected_patterns)}")

    if report.issues:
        lines.append("Issues:")
        lines.extend(f"  - {issue}" for issue in report.issues)

    if report.suggestions:
        lines.append("Suggestions:")
        lines.extend(f"  - {suggestion}" for suggestion in report.suggestions)

    return "\n".join(lines)


def generate_strong_password(length: int = 16) -> str:
    if length < 12:
        length = 12

    groups = (
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        "!@#$%^&*()-_=+[]{};:,.?/",
    )
    password_chars = [secrets.choice(group) for group in groups]
    all_characters = "".join(groups)

    while len(password_chars) < length:
        password_chars.append(secrets.choice(all_characters))

    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)


def run_cli(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    password = prompt_for_password(args.password)
    if not password:
        parser.error("Password cannot be empty.")

    report = analyze_password(password)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_report(report))

    return 0


def launch_gui(initial_password: str = "") -> int:
    try:
        import tkinter as tk
        from tkinter import ttk
    except ImportError as exc:
        raise RuntimeError("Tkinter is not available in this Python install.") from exc

    root = tk.Tk()
    root.title("Password Predictor")
    root.geometry("840x620")
    root.minsize(760, 560)
    root.configure(bg="#eef2f6", padx=18, pady=18)

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    progress_styles = {
        "Very Weak": "VeryWeak.Horizontal.TProgressbar",
        "Weak": "Weak.Horizontal.TProgressbar",
        "Moderate": "Moderate.Horizontal.TProgressbar",
        "Strong": "Strong.Horizontal.TProgressbar",
        "Very Strong": "VeryStrong.Horizontal.TProgressbar",
    }
    rating_colors = {
        "Very Weak": "#b42318",
        "Weak": "#d92d20",
        "Moderate": "#b54708",
        "Strong": "#027a48",
        "Very Strong": "#065f46",
    }

    for rating, style_name in progress_styles.items():
        color = rating_colors[rating]
        style.configure(
            style_name,
            troughcolor="#d0d5dd",
            background=color,
            bordercolor=color,
            lightcolor=color,
            darkcolor=color,
        )

    root.grid_columnconfigure(0, weight=1)
    root.grid_rowconfigure(2, weight=1)
    root.grid_rowconfigure(3, weight=1)

    password_var = tk.StringVar(value=initial_password)
    show_password_var = tk.BooleanVar(value=False)
    score_var = tk.StringVar(value="-- / 100")
    rating_var = tk.StringVar(value="Start typing to analyze")
    length_var = tk.StringVar(value="Length: 0")
    entropy_var = tk.StringVar(value="Estimated entropy: 0.0 bits")
    patterns_var = tk.StringVar(value="Detected patterns: None")
    issues_var = tk.StringVar(value="No analysis yet.")
    suggestions_var = tk.StringVar(value="Try a long and unique password.")
    footer_var = tk.StringVar(value="Live analysis stays local on your machine.")
    last_report: Dict[str, str] = {"json": ""}

    header = tk.Frame(root, bg="#eef2f6")
    header.grid(row=0, column=0, sticky="ew", pady=(0, 14))
    header.grid_columnconfigure(0, weight=1)

    tk.Label(
        header,
        text="Password Predictor",
        font=("Segoe UI", 24, "bold"),
        bg="#eef2f6",
        fg="#101828",
    ).grid(row=0, column=0, sticky="w")
    tk.Label(
        header,
        text="Desktop password strength checker with live feedback.",
        font=("Segoe UI", 10),
        bg="#eef2f6",
        fg="#475467",
    ).grid(row=1, column=0, sticky="w", pady=(4, 0))

    input_card = tk.Frame(root, bg="#ffffff", bd=1, relief="solid", padx=16, pady=16)
    input_card.grid(row=1, column=0, sticky="ew", pady=(0, 14))
    input_card.grid_columnconfigure(0, weight=1)

    tk.Label(
        input_card,
        text="Password",
        font=("Segoe UI", 11, "bold"),
        bg="#ffffff",
        fg="#101828",
    ).grid(row=0, column=0, sticky="w")

    entry = tk.Entry(
        input_card,
        textvariable=password_var,
        show="*",
        font=("Consolas", 14),
        relief="solid",
        bd=1,
        bg="#f8fafc",
        fg="#101828",
        insertbackground="#101828",
    )
    entry.grid(row=1, column=0, sticky="ew", pady=(8, 12), ipady=8)

    controls = tk.Frame(input_card, bg="#ffffff")
    controls.grid(row=2, column=0, sticky="ew")
    controls.grid_columnconfigure(3, weight=1)

    def toggle_password_visibility() -> None:
        entry.configure(show="" if show_password_var.get() else "*")

    tk.Checkbutton(
        controls,
        text="Show password",
        variable=show_password_var,
        command=toggle_password_visibility,
        bg="#ffffff",
        fg="#344054",
        activebackground="#ffffff",
        activeforeground="#344054",
        selectcolor="#ffffff",
        font=("Segoe UI", 10),
    ).grid(row=0, column=0, sticky="w")

    def set_generated_password() -> None:
        password_var.set(generate_strong_password())
        footer_var.set("Generated a random 16-character password.")

    def clear_password() -> None:
        password_var.set("")
        footer_var.set("Cleared the current password.")

    def copy_report() -> None:
        if not last_report["json"]:
            footer_var.set("Nothing to copy yet.")
            return
        root.clipboard_clear()
        root.clipboard_append(last_report["json"])
        footer_var.set("Copied the current report JSON to the clipboard.")

    tk.Button(
        controls,
        text="Generate Strong Password",
        command=set_generated_password,
        font=("Segoe UI", 10, "bold"),
        bg="#1570ef",
        fg="#ffffff",
        activebackground="#175cd3",
        activeforeground="#ffffff",
        relief="flat",
        padx=12,
        pady=8,
        cursor="hand2",
    ).grid(row=0, column=1, padx=(14, 8), sticky="w")

    tk.Button(
        controls,
        text="Copy Report JSON",
        command=copy_report,
        font=("Segoe UI", 10),
        bg="#12b76a",
        fg="#ffffff",
        activebackground="#039855",
        activeforeground="#ffffff",
        relief="flat",
        padx=12,
        pady=8,
        cursor="hand2",
    ).grid(row=0, column=2, padx=(0, 8), sticky="w")

    tk.Button(
        controls,
        text="Clear",
        command=clear_password,
        font=("Segoe UI", 10),
        bg="#eaecf0",
        fg="#344054",
        activebackground="#d0d5dd",
        activeforeground="#344054",
        relief="flat",
        padx=12,
        pady=8,
        cursor="hand2",
    ).grid(row=0, column=3, sticky="e")

    score_card = tk.Frame(root, bg="#ffffff", bd=1, relief="solid", padx=16, pady=16)
    score_card.grid(row=2, column=0, sticky="nsew", pady=(0, 14))
    score_card.grid_columnconfigure(1, weight=1)

    tk.Label(
        score_card,
        text="Strength Score",
        font=("Segoe UI", 11, "bold"),
        bg="#ffffff",
        fg="#101828",
    ).grid(row=0, column=0, sticky="w")

    score_label = tk.Label(
        score_card,
        textvariable=score_var,
        font=("Segoe UI", 28, "bold"),
        bg="#ffffff",
        fg="#101828",
    )
    score_label.grid(row=1, column=0, sticky="w", pady=(8, 4))

    rating_label = tk.Label(
        score_card,
        textvariable=rating_var,
        font=("Segoe UI", 13, "bold"),
        bg="#ffffff",
        fg="#475467",
    )
    rating_label.grid(row=2, column=0, sticky="w")

    progress = ttk.Progressbar(
        score_card,
        orient="horizontal",
        mode="determinate",
        maximum=100,
        style=progress_styles["Moderate"],
    )
    progress.grid(row=1, column=1, rowspan=2, sticky="ew", padx=(24, 0))

    stats = tk.Frame(score_card, bg="#ffffff")
    stats.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(18, 0))
    stats.grid_columnconfigure(0, weight=1)
    stats.grid_columnconfigure(1, weight=1)
    stats.grid_columnconfigure(2, weight=1)

    for index, text_var in enumerate((length_var, entropy_var, patterns_var)):
        tk.Label(
            stats,
            textvariable=text_var,
            font=("Segoe UI", 10),
            bg="#f8fafc",
            fg="#344054",
            anchor="w",
            justify="left",
            padx=12,
            pady=10,
            bd=1,
            relief="solid",
        ).grid(row=0, column=index, sticky="ew", padx=(0 if index == 0 else 10, 0))

    feedback = tk.Frame(root, bg="#eef2f6")
    feedback.grid(row=3, column=0, sticky="nsew")
    feedback.grid_columnconfigure(0, weight=1)
    feedback.grid_columnconfigure(1, weight=1)
    feedback.grid_rowconfigure(0, weight=1)

    issues_card = tk.Frame(feedback, bg="#ffffff", bd=1, relief="solid", padx=16, pady=16)
    issues_card.grid(row=0, column=0, sticky="nsew", padx=(0, 7))

    tk.Label(
        issues_card,
        text="Issues",
        font=("Segoe UI", 11, "bold"),
        bg="#ffffff",
        fg="#101828",
    ).grid(row=0, column=0, sticky="w")
    tk.Label(
        issues_card,
        textvariable=issues_var,
        font=("Segoe UI", 10),
        bg="#ffffff",
        fg="#475467",
        justify="left",
        anchor="nw",
        wraplength=340,
    ).grid(row=1, column=0, sticky="nw", pady=(10, 0))

    suggestions_card = tk.Frame(
        feedback, bg="#ffffff", bd=1, relief="solid", padx=16, pady=16
    )
    suggestions_card.grid(row=0, column=1, sticky="nsew", padx=(7, 0))

    tk.Label(
        suggestions_card,
        text="Suggestions",
        font=("Segoe UI", 11, "bold"),
        bg="#ffffff",
        fg="#101828",
    ).grid(row=0, column=0, sticky="w")
    tk.Label(
        suggestions_card,
        textvariable=suggestions_var,
        font=("Segoe UI", 10),
        bg="#ffffff",
        fg="#475467",
        justify="left",
        anchor="nw",
        wraplength=340,
    ).grid(row=1, column=0, sticky="nw", pady=(10, 0))

    footer = tk.Label(
        root,
        textvariable=footer_var,
        font=("Segoe UI", 10),
        bg="#eef2f6",
        fg="#475467",
        anchor="w",
    )
    footer.grid(row=4, column=0, sticky="ew", pady=(12, 0))

    def render_report() -> None:
        password = password_var.get()
        if not password:
            score_var.set("-- / 100")
            rating_var.set("Start typing to analyze")
            rating_label.configure(fg="#475467")
            progress.configure(style=progress_styles["Moderate"], value=0)
            length_var.set("Length: 0")
            entropy_var.set("Estimated entropy: 0.0 bits")
            patterns_var.set("Detected patterns: None")
            issues_var.set("No analysis yet.")
            suggestions_var.set("Try a long and unique password.")
            last_report["json"] = ""
            return

        report = analyze_password(password)
        score_var.set(f"{report.score} / 100")
        rating_var.set(report.rating)
        rating_label.configure(fg=rating_colors[report.rating])
        progress.configure(style=progress_styles[report.rating], value=report.score)
        length_var.set(f"Length: {report.password_length}")
        entropy_var.set(f"Estimated entropy: {report.entropy_bits:.1f} bits")
        if report.detected_patterns:
            patterns_var.set(
                f"Detected patterns: {', '.join(report.detected_patterns)}"
            )
        else:
            patterns_var.set("Detected patterns: None")
        issues_var.set(
            "\n".join(f"- {issue}" for issue in report.issues)
            or "No major issues detected."
        )
        suggestions_var.set(
            "\n".join(f"- {suggestion}" for suggestion in report.suggestions)
            or "No suggestions needed."
        )
        last_report["json"] = json.dumps(report.to_dict(), indent=2)

    password_var.trace_add("write", lambda *_: render_report())
    root.bind("<Escape>", lambda _event: root.destroy())
    entry.focus_set()
    render_report()
    root.mainloop()
    return 0


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.gui and args.json:
        parser.error("--json cannot be used together with --gui.")

    use_gui = args.gui or (args.password is None and not args.json and not args.cli)
    if use_gui:
        try:
            return launch_gui(initial_password=args.password or "")
        except Exception as exc:
            print(f"GUI unavailable ({exc}). Falling back to CLI mode.", file=sys.stderr)

    return run_cli(args, parser)


if __name__ == "__main__":
    raise SystemExit(main())
