import tkinter as tk
from tkinter import scrolledtext
import threading
import re
from io import StringIO
from contextlib import redirect_stdout

import phsishing


# =========================
# CYBERSHIELD THEME
# =========================

BG = "#050914"
PANEL = "#0B1426"
INPUT_BG = "#101D33"
OUTPUT_BG = "#080E1B"

BLUE = "#1677FF"
BRIGHT_BLUE = "#299CFF"
LIGHT_BLUE = "#8CCBFF"

WHITE = "#F1F6FF"
MUTED = "#8294B2"

GREEN = "#00FF88"
ORANGE = "#FFAA00"
RED = "#FF3333"

BORDER = "#1B355A"


# =========================
# MAIN WINDOW
# =========================

root = tk.Tk()

root.title("CyberShield | Phishing Detection System")
root.geometry("950x700")
root.minsize(800, 600)
root.configure(bg=BG)


# =========================
# HEADER
# =========================

header = tk.Frame(root, bg=BG)
header.pack(fill="x", padx=30, pady=(25, 10))

title = tk.Label(
    header,
    text="CYBERSHIELD",
    font=("Segoe UI", 27, "bold"),
    fg=BRIGHT_BLUE,
    bg=BG
)
title.pack(anchor="w")

subtitle = tk.Label(
    header,
    text="ADVANCED PHISHING DETECTION SYSTEM",
    font=("Segoe UI", 10, "bold"),
    fg=MUTED,
    bg=BG
)
subtitle.pack(anchor="w", pady=(2, 0))


# =========================
# STATUS
# =========================

status_frame = tk.Frame(root, bg=BG)
status_frame.pack(fill="x", padx=32, pady=(8, 15))

status_label = tk.Label(
    status_frame,
    text="● SYSTEM READY",
    font=("Segoe UI", 10, "bold"),
    fg=GREEN,
    bg=BG
)
status_label.pack(anchor="w")


# =========================
# INPUT PANEL
# =========================

input_panel = tk.Frame(
    root,
    bg=PANEL,
    highlightbackground=BORDER,
    highlightthickness=1
)
input_panel.pack(fill="x", padx=30, pady=10)

input_title = tk.Label(
    input_panel,
    text="TARGET ANALYSIS",
    font=("Segoe UI", 12, "bold"),
    fg=LIGHT_BLUE,
    bg=PANEL
)
input_title.pack(anchor="w", padx=20, pady=(15, 8))

input_box = tk.Entry(
    input_panel,
    font=("Segoe UI", 13),
    bg=INPUT_BG,
    fg=WHITE,
    insertbackground=WHITE,
    relief="flat",
    highlightthickness=1,
    highlightbackground=BORDER,
    highlightcolor=BLUE
)
input_box.pack(fill="x", padx=20, ipady=12)

placeholder = "Paste an email address or website URL here..."


def add_placeholder(event=None):
    if not input_box.get().strip():
        input_box.insert(0, placeholder)
        input_box.config(fg=MUTED)


def remove_placeholder(event=None):
    if input_box.get() == placeholder:
        input_box.delete(0, tk.END)
        input_box.config(fg=WHITE)


input_box.insert(0, placeholder)
input_box.config(fg=MUTED)

input_box.bind("<FocusIn>", remove_placeholder)
input_box.bind("<FocusOut>", add_placeholder)


# =========================
# SCAN BUTTON
# =========================

def scan_worker(value):
    output = StringIO()

    try:
        with redirect_stdout(output):
            phsishing.scan(value)

        report = output.getvalue()

        if not report.strip():
            report = "The scanner completed but did not return any report."

    except Exception as error:
        report = f"SCAN ERROR:\n{error}"

    root.after(0, finish_scan, report)


def run_scan():
    value = input_box.get().strip()

    if not value or value == placeholder:
        status_label.config(
            text="● PLEASE ENTER AN EMAIL OR URL",
            fg=ORANGE
        )
        return

    results.config(state="normal")
    results.delete("1.0", tk.END)
    results.insert(tk.END, "\n   ANALYZING TARGET...\n")
    results.config(state="disabled")

    scan_button.config(state="disabled", text="SCANNING...")
    status_label.config(text="● ANALYSIS IN PROGRESS", fg=ORANGE)

    thread = threading.Thread(
        target=scan_worker,
        args=(value,),
        daemon=True
    )
    thread.start()


scan_button = tk.Button(
    input_panel,
    text="START SCAN",
    font=("Segoe UI", 12, "bold"),
    bg=BLUE,
    fg=WHITE,
    activebackground=BRIGHT_BLUE,
    activeforeground=WHITE,
    relief="flat",
    cursor="hand2",
    command=run_scan
)
scan_button.pack(fill="x", padx=20, pady=18, ipady=8)


# =========================
# RESULTS PANEL
# =========================

results_panel = tk.Frame(
    root,
    bg=PANEL,
    highlightbackground=BORDER,
    highlightthickness=1
)
results_panel.pack(
    fill="both",
    expand=True,
    padx=30,
    pady=(10, 20)
)

results_title = tk.Label(
    results_panel,
    text="SCAN RESULTS",
    font=("Segoe UI", 12, "bold"),
    fg=LIGHT_BLUE,
    bg=PANEL
)
results_title.pack(anchor="w", padx=20, pady=(15, 10))


results = scrolledtext.ScrolledText(
    results_panel,
    font=("Consolas", 10),
    bg=OUTPUT_BG,
    fg=WHITE,
    insertbackground=WHITE,
    relief="flat",
    wrap=tk.WORD,
    padx=15,
    pady=15,
    state="disabled"
)
results.pack(
    fill="both",
    expand=True,
    padx=15,
    pady=(0, 15)
)


# =========================
# VERDICT FORMATTING
# =========================

results.tag_configure(
    "safe_verdict",
    font=("Segoe UI", 40, "bold"),
    foreground=GREEN,
    justify="center",
    spacing1=12,
    spacing3=12
)

results.tag_configure(
    "suspicious_verdict",
    font=("Segoe UI", 40, "bold"),
    foreground=ORANGE,
    justify="center",
    spacing1=12,
    spacing3=12
)

results.tag_configure(
    "highrisk_verdict",
    font=("Segoe UI", 40, "bold"),
    foreground=RED,
    justify="center",
    spacing1=12,
    spacing3=12
)


# =========================
# FINISH SCAN
# =========================

def finish_scan(report):

    scan_button.config(
        state="normal",
        text="START SCAN"
    )

    status_label.config(
        text="● SCAN COMPLETE",
        fg=GREEN
    )

    # Normalize escaped line breaks
    report = report.replace("\\r\\n", "\n")
    report = report.replace("\\n", "\n")
    report = report.replace("\\r", "\n")

    # Find the final verdict
    verdict_match = re.search(
        r"(?:FINAL\s+VERDICT|OVERALL\s+VERDICT|VERDICT)"
        r"\s*[:\-]?\s*(HIGH\s+RISK|SUSPICIOUS|SAFE)",
        report,
        re.IGNORECASE
    )

    results.config(state="normal")
    results.delete("1.0", tk.END)

    if verdict_match:

        verdict = re.sub(
            r"\s+",
            " ",
            verdict_match.group(1).upper()
        )

        if verdict == "SAFE":
            tag = "safe_verdict"

        elif verdict == "SUSPICIOUS":
            tag = "suspicious_verdict"

        else:
            tag = "highrisk_verdict"

        results.insert(
            tk.END,
            "\n" + verdict + "\n\n",
            tag
        )

        # Remove the original verdict line
        report = (
            report[:verdict_match.start()]
            + report[verdict_match.end():]
        )

    results.insert(tk.END, report)

    results.config(state="disabled")


# =========================
# KEYBOARD SHORTCUT
# =========================

root.bind("<Return>", lambda event: run_scan())


# =========================
# FOOTER
# =========================

footer = tk.Label(
    root,
    text="CYBERSHIELD  |  PHISHING DETECTION & SECURITY ANALYSIS",
    font=("Segoe UI", 8),
    fg=MUTED,
    bg=BG
)
footer.pack(pady=(0, 10))


# =========================
# START APPLICATION
# =========================

root.mainloop()