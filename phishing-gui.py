
import tkinter as tk
from tkinter import scrolledtext, messagebox
from contextlib import redirect_stdout
from io import StringIO
import threading
import phsishing


# ==========================================
# CYBERSHIELD COLOR THEME
# ==========================================

BG = "#050914"
PANEL = "#0B1426"
INPUT_BG = "#101D33"
OUTPUT_BG = "#080E1B"

BLUE = "#1677FF"
BRIGHT_BLUE = "#299CFF"
LIGHT_BLUE = "#8CCBFF"

WHITE = "#F1F6FF"
MUTED = "#8294B2"
BORDER = "#1B355A"


# ==========================================
# MAIN WINDOW
# ==========================================

root = tk.Tk()
root.title("CyberShield | Phishing Detection System")
root.geometry("950x700")
root.minsize(800, 600)
root.configure(bg=BG)


# ==========================================
# HEADER
# ==========================================

header = tk.Frame(root, bg=BG)
header.pack(fill="x", padx=35, pady=(25, 10))

logo = tk.Label(
    header,
    text="⬡",
    font=("Segoe UI", 38, "bold"),
    fg=BRIGHT_BLUE,
    bg=BG
)
logo.pack(side="left", padx=(0, 12))

heading_frame = tk.Frame(header, bg=BG)
heading_frame.pack(side="left")

tk.Label(
    heading_frame,
    text="CYBERSHIELD",
    font=("Segoe UI", 27, "bold"),
    fg=WHITE,
    bg=BG
).pack(anchor="w")

tk.Label(
    heading_frame,
    text="ADVANCED EMAIL & URL THREAT DETECTION",
    font=("Segoe UI", 9, "bold"),
    fg=LIGHT_BLUE,
    bg=BG
).pack(anchor="w", pady=(2, 0))


# System status
status_frame = tk.Frame(header, bg=BG)
status_frame.pack(side="right", anchor="center")

status_dot = tk.Label(
    status_frame,
    text="●",
    font=("Segoe UI", 11),
    fg="#20D99A",
    bg=BG
)
status_dot.pack(side="left", padx=(0, 6))

status_label = tk.Label(
    status_frame,
    text="SYSTEM READY",
    font=("Segoe UI", 9, "bold"),
    fg="#20D99A",
    bg=BG
)
status_label.pack(side="left")


# ==========================================
# DIVIDER
# ==========================================

tk.Frame(
    root,
    bg=BORDER,
    height=1
).pack(fill="x", padx=35, pady=12)


# ==========================================
# MAIN CONTENT
# ==========================================

main = tk.Frame(root, bg=BG)
main.pack(fill="both", expand=True, padx=35, pady=10)

tk.Label(
    main,
    text="THREAT ANALYSIS",
    font=("Segoe UI", 15, "bold"),
    fg=WHITE,
    bg=BG
).pack(anchor="w")

tk.Label(
    main,
    text="Enter an email address or URL to investigate potential threats.",
    font=("Segoe UI", 10),
    fg=MUTED,
    bg=BG
).pack(anchor="w", pady=(4, 15))


# ==========================================
# INPUT PANEL
# ==========================================

input_panel = tk.Frame(
    main,
    bg=PANEL,
    highlightbackground=BORDER,
    highlightthickness=1
)
input_panel.pack(fill="x", pady=(0, 18))

tk.Label(
    input_panel,
    text="TARGET EMAIL OR URL",
    font=("Segoe UI", 9, "bold"),
    fg=LIGHT_BLUE,
    bg=PANEL
).pack(anchor="w", padx=18, pady=(15, 8))


input_box = tk.Entry(
    input_panel,
    font=("Consolas", 13),
    bg=INPUT_BG,
    fg=WHITE,
    insertbackground=WHITE,
    relief="flat",
    bd=0
)
input_box.pack(fill="x", padx=18, ipady=12)

PLACEHOLDER = "Enter email address or website URL..."
input_box.insert(0, PLACEHOLDER)


def clear_placeholder(event):
    if input_box.get() == PLACEHOLDER:
        input_box.delete(0, tk.END)


def restore_placeholder(event):
    if not input_box.get().strip():
        input_box.insert(0, PLACEHOLDER)


input_box.bind("<FocusIn>", clear_placeholder)
input_box.bind("<FocusOut>", restore_placeholder)


# ==========================================
# SCAN FUNCTIONS
# ==========================================

def set_status(message, color):
    status_label.config(text=message, fg=color)
    status_dot.config(fg=color)


def finish_scan(report):

    # Convert escaped newline sequences into real line breaks.
    # Also handle escaped carriage returns if present.
    report = report.replace("\\r\\n", "\n")
    report = report.replace("\\n", "\n")
    report = report.replace("\\r", "\n")

    results.config(state="normal")
    results.delete("1.0", tk.END)
    results.insert(tk.END, report)
    results.config(state="disabled")

    scan_button.config(
        text="SCAN FOR THREATS",
        state="normal",
        bg=BLUE
    )

    set_status("SYSTEM READY", "#20D99A")


def scan_worker(value):

    output = StringIO()

    try:
        with redirect_stdout(output):
            phsishing.scan(value)

        report = output.getvalue()

        if not report.strip():
            report = "The scan completed, but no report was returned."

    except Exception as error:
        report = f"SCAN ERROR\n\n{error}"

    root.after(0, finish_scan, report)


def run_scan():

    value = input_box.get().strip()

    if not value or value == PLACEHOLDER:
        messagebox.showwarning(
            "Input Required",
            "Please enter an email address or URL."
        )
        return

    scan_button.config(
        text="SCANNING...",
        state="disabled",
        bg="#174477"
    )

    set_status("INVESTIGATING...", BRIGHT_BLUE)

    results.config(state="normal")
    results.delete("1.0", tk.END)
    results.insert(
        tk.END,
        "\n\n"
        "       CYBERSHIELD INVESTIGATION IN PROGRESS\n\n"
        "       Analyzing the submitted target...\n"
        "       Please wait for the scan to complete."
    )
    results.config(state="disabled")

    threading.Thread(
        target=scan_worker,
        args=(value,),
        daemon=True
    ).start()


# ==========================================
# SCAN BUTTON
# ==========================================

button_frame = tk.Frame(input_panel, bg=PANEL)
button_frame.pack(fill="x", padx=18, pady=15)

scan_button = tk.Button(
    button_frame,
    text="SCAN FOR THREATS",
    font=("Segoe UI", 10, "bold"),
    bg=BLUE,
    fg=WHITE,
    activebackground=BRIGHT_BLUE,
    activeforeground=WHITE,
    relief="flat",
    bd=0,
    cursor="hand2",
    command=run_scan
)
scan_button.pack(fill="x", ipady=11)


# ==========================================
# RESULTS PANEL
# ==========================================

results_heading = tk.Frame(main, bg=BG)
results_heading.pack(fill="x", pady=(0, 9))

tk.Label(
    results_heading,
    text="SCAN REPORT",
    font=("Segoe UI", 12, "bold"),
    fg=WHITE,
    bg=BG
).pack(side="left")

tk.Label(
    results_heading,
    text="LIVE OUTPUT",
    font=("Segoe UI", 8, "bold"),
    fg=LIGHT_BLUE,
    bg=BG
).pack(side="right")


results = scrolledtext.ScrolledText(
    main,
    font=("Consolas", 10),
    bg=OUTPUT_BG,
    fg="#D6E7FF",
    insertbackground=WHITE,
    selectbackground="#174477",
    relief="flat",
    bd=0,
    wrap=tk.WORD,
    padx=16,
    pady=15,
    height=17,
    highlightbackground=BORDER,
    highlightthickness=1
)

results.pack(fill="both", expand=True)

results.insert(
    tk.END,
    "\n\n"
    "       ┌─────────────────────────────────────────────┐\n"
    "       │                                             │\n"
    "       │              CYBERSHIELD                    │\n"
    "       │                                             │\n"
    "       │          THREAT DETECTION CONSOLE           │\n"
    "       │                                             │\n"
    "       │       Enter a target above to begin.        │\n"
    "       │                                             │\n"
    "       └─────────────────────────────────────────────┘\n"
)

results.config(state="disabled")


# ==========================================
# FOOTER
# ==========================================

footer = tk.Frame(root, bg=BG)
footer.pack(fill="x", padx=35, pady=(12, 18))

tk.Frame(
    footer,
    bg=BORDER,
    height=1
).pack(fill="x", pady=(0, 10))

tk.Label(
    footer,
    text="CYBERSHIELD  |  PHISHING DETECTION SYSTEM",
    font=("Segoe UI", 8, "bold"),
    fg=MUTED,
    bg=BG
).pack(side="left")

tk.Label(
    footer,
    text="SECURITY ANALYSIS CONSOLE",
    font=("Segoe UI", 8),
    fg=LIGHT_BLUE,
    bg=BG
).pack(side="right")


# ==========================================
# KEYBOARD SHORTCUT
# ==========================================

root.bind("<Return>", lambda event: run_scan())


# ==========================================
# START APPLICATION
# ==========================================

root.mainloop()
