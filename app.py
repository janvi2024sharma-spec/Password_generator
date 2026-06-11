"""Tkinter GUI for the advanced random password generator."""

from __future__ import annotations

import csv
from datetime import datetime
import json
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from password_core import PasswordPolicy, PasswordResult, generate_many


APP_TITLE = "Advanced Password Generator"


class PasswordGeneratorApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("900x620")
        self.minsize(760, 540)
        self.configure(bg="#f4f7fb")
        self.history: list[dict[str, str]] = []

        self.length_var = tk.IntVar(value=18)
        self.count_var = tk.IntVar(value=5)
        self.lower_var = tk.BooleanVar(value=True)
        self.upper_var = tk.BooleanVar(value=True)
        self.digits_var = tk.BooleanVar(value=True)
        self.symbols_var = tk.BooleanVar(value=True)
        self.ambiguous_var = tk.BooleanVar(value=True)
        self.required_var = tk.BooleanVar(value=True)
        self.repeat_var = tk.BooleanVar(value=True)
        self.exclude_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Ready")

        self._configure_style()
        self._build_layout()

    def _configure_style(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background="#f4f7fb")
        style.configure("Header.TLabel", background="#10151f", foreground="#f2c94c", font=("Segoe UI", 24, "bold"))
        style.configure("Subheader.TLabel", background="#10151f", foreground="#f7f7f7", font=("Segoe UI", 10))
        style.configure("TLabel", background="#f4f7fb", foreground="#1b2430", font=("Segoe UI", 10))
        style.configure("TButton", font=("Segoe UI", 10, "bold"), padding=8)
        style.configure("Accent.TButton", background="#2563eb", foreground="#ffffff")
        style.configure("Treeview", rowheight=28, font=("Consolas", 10))
        style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))

    def _build_layout(self) -> None:
        header = tk.Frame(self, bg="#10151f", height=110)
        header.pack(fill="x")
        header.pack_propagate(False)

        ttk.Label(header, text="Python Programming", style="Header.TLabel").pack(anchor="w", padx=28, pady=(22, 0))
        ttk.Label(
            header,
            text="Project 3: Advanced Random Password Generator",
            style="Subheader.TLabel",
        ).pack(anchor="w", padx=30, pady=(4, 0))

        body = ttk.Frame(self, padding=18)
        body.pack(fill="both", expand=True)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        controls = ttk.LabelFrame(body, text="Security Settings", padding=14)
        controls.grid(row=0, column=0, sticky="nsw", padx=(0, 14))

        results = ttk.Frame(body)
        results.grid(row=0, column=1, sticky="nsew")
        results.rowconfigure(1, weight=1)
        results.columnconfigure(0, weight=1)

        self._build_controls(controls)
        self._build_results(results)

        ttk.Label(self, textvariable=self.status_var, anchor="w", padding=(12, 6)).pack(fill="x")

    def _build_controls(self, parent: ttk.Frame) -> None:
        ttk.Label(parent, text="Password length").grid(row=0, column=0, sticky="w")
        ttk.Spinbox(parent, from_=8, to=128, textvariable=self.length_var, width=8).grid(row=0, column=1, sticky="e", pady=6)

        ttk.Label(parent, text="How many").grid(row=1, column=0, sticky="w")
        ttk.Spinbox(parent, from_=1, to=100, textvariable=self.count_var, width=8).grid(row=1, column=1, sticky="e", pady=6)

        checks = [
            ("Lowercase letters", self.lower_var),
            ("Uppercase letters", self.upper_var),
            ("Numbers", self.digits_var),
            ("Symbols", self.symbols_var),
            ("Remove ambiguous chars", self.ambiguous_var),
            ("Require each selected type", self.required_var),
            ("Avoid repeated neighbors", self.repeat_var),
        ]
        for index, (label, variable) in enumerate(checks, start=2):
            ttk.Checkbutton(parent, text=label, variable=variable).grid(row=index, column=0, columnspan=2, sticky="w", pady=4)

        ttk.Label(parent, text="Exclude characters").grid(row=9, column=0, columnspan=2, sticky="w", pady=(16, 4))
        ttk.Entry(parent, textvariable=self.exclude_var, width=28).grid(row=10, column=0, columnspan=2, sticky="ew")

        ttk.Button(parent, text="Generate", style="Accent.TButton", command=self.generate).grid(row=11, column=0, columnspan=2, sticky="ew", pady=(18, 6))
        ttk.Button(parent, text="Copy Selected", command=self.copy_selected).grid(row=12, column=0, columnspan=2, sticky="ew", pady=6)
        ttk.Button(parent, text="Export CSV", command=lambda: self.export_history("csv")).grid(row=13, column=0, columnspan=2, sticky="ew", pady=6)
        ttk.Button(parent, text="Export JSON", command=lambda: self.export_history("json")).grid(row=14, column=0, columnspan=2, sticky="ew", pady=6)
        ttk.Button(parent, text="Clear History", command=self.clear_history).grid(row=15, column=0, columnspan=2, sticky="ew", pady=6)

    def _build_results(self, parent: ttk.Frame) -> None:
        summary = ttk.LabelFrame(parent, text="Generated Passwords", padding=10)
        summary.grid(row=0, column=0, sticky="ew")
        summary.columnconfigure(0, weight=1)

        self.notes_text = tk.Text(summary, height=4, wrap="word", relief="flat", bg="#ffffff", fg="#1b2430", font=("Segoe UI", 10))
        self.notes_text.grid(row=0, column=0, sticky="ew")
        self.notes_text.insert("1.0", "Click Generate to create strong passwords with entropy analysis.")
        self.notes_text.configure(state="disabled")

        table_frame = ttk.Frame(parent)
        table_frame.grid(row=1, column=0, sticky="nsew", pady=(12, 0))
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

        columns = ("created", "password", "strength", "entropy")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")
        for column, width in [("created", 145), ("password", 360), ("strength", 100), ("entropy", 100)]:
            self.tree.heading(column, text=column.title())
            self.tree.column(column, width=width, anchor="w")

        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")

    def _policy_from_form(self) -> PasswordPolicy:
        return PasswordPolicy(
            length=int(self.length_var.get()),
            use_lowercase=self.lower_var.get(),
            use_uppercase=self.upper_var.get(),
            use_digits=self.digits_var.get(),
            use_symbols=self.symbols_var.get(),
            exclude_ambiguous=self.ambiguous_var.get(),
            exclude_characters=self.exclude_var.get(),
            require_each_selected_type=self.required_var.get(),
            avoid_repeating_neighbors=self.repeat_var.get(),
        )

    def generate(self) -> None:
        try:
            results = generate_many(self._policy_from_form(), int(self.count_var.get()))
        except ValueError as exc:
            messagebox.showerror(APP_TITLE, str(exc))
            return

        self.tree.delete(*self.tree.get_children())
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        for result in results:
            row = self._history_row(now, result)
            self.history.append(row)
            self.tree.insert("", "end", values=(row["created"], row["password"], row["strength"], row["entropy_bits"]))

        best = max(results, key=lambda item: item.entropy_bits)
        self._set_notes(best)
        self.status_var.set(f"Generated {len(results)} password(s).")

    def _history_row(self, created: str, result: PasswordResult) -> dict[str, str]:
        return {
            "created": created,
            "password": result.password,
            "strength": result.strength_label,
            "entropy_bits": f"{result.entropy_bits:.1f}",
            "notes": " ".join(result.security_notes),
        }

    def _set_notes(self, result: PasswordResult) -> None:
        text = (
            f"Best result strength: {result.strength_label}\n"
            f"Estimated entropy: {result.entropy_bits:.1f} bits\n"
            + "\n".join(f"- {note}" for note in result.security_notes)
        )
        self.notes_text.configure(state="normal")
        self.notes_text.delete("1.0", "end")
        self.notes_text.insert("1.0", text)
        self.notes_text.configure(state="disabled")

    def copy_selected(self) -> None:
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo(APP_TITLE, "Select a password first.")
            return
        password = self.tree.item(selected[0], "values")[1]
        self.clipboard_clear()
        self.clipboard_append(password)
        self.status_var.set("Selected password copied to clipboard.")

    def export_history(self, file_type: str) -> None:
        if not self.history:
            messagebox.showinfo(APP_TITLE, "Generate passwords before exporting.")
            return

        extension = ".csv" if file_type == "csv" else ".json"
        path = filedialog.asksaveasfilename(
            title="Export password history",
            defaultextension=extension,
            filetypes=[(file_type.upper(), f"*{extension}")],
            initialfile=f"password-history-{datetime.now():%Y%m%d-%H%M%S}{extension}",
        )
        if not path:
            return

        output_path = Path(path)
        if file_type == "csv":
            with output_path.open("w", newline="", encoding="utf-8") as file:
                writer = csv.DictWriter(file, fieldnames=self.history[0].keys())
                writer.writeheader()
                writer.writerows(self.history)
        else:
            output_path.write_text(json.dumps(self.history, indent=2), encoding="utf-8")

        self.status_var.set(f"Exported history to {output_path.name}.")

    def clear_history(self) -> None:
        self.history.clear()
        self.tree.delete(*self.tree.get_children())
        self.status_var.set("History cleared.")


if __name__ == "__main__":
    PasswordGeneratorApp().mainloop()
