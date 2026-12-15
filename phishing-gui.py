import tkinter as tk
from tkinter import scrolledtext, messagebox
from contextlib import redirect_stdout
from io import StringIO
import threading

import phsishing


# =====================================
# WINDOW
# =====================================

root = tk.Tk()
root.title("CyberShield - Phishing Detector")
root.geometry("950x700")
root.configure(bg="#101827")


# =====================================
# TITLE
# =====================================

title = tk.Label(
    root,
    text="CYBERSHIELD",
    font=("Arial", 28, "bold"),
    fg="#00e5ff",
    bg="#101827"
)
title.pack(pady=(20, 5))

subtitle = tk.Label(
    root,
    text="EMAIL & URL THREAT DETECTION SYSTEM",
    font=("Arial", 12),
    fg="white",
    bg="#101827"
)
subtitle.pack()


# =====================================
# INPUT
# =====================================

input_label = tk.Label(
    root,
    text="ENTER EMAIL ADDRESS OR URL",
    font=("Arial", 13, "bold"),
    fg="white",
    bg="#101827"
)
input_label.pack(pady=(30, 10))


input_box = tk.Entry(
    root,
    width=75,
    font=("Arial", 13),
    bg="#1e293b",
    fg="white",
    insertbackground="white"
)
input_box.pack(ipady=12)


# =====================================
# RESULTS
# =====================================

result_label = tk.Label(
    root,
    text="SCAN RESULTS",
    font=("Arial", 14, "bold"),
    fg="#00e5ff",
    bg="#101827"
)
result_label.pack(pady=(25, 10))


results = scrolledtext.ScrolledText(
    root,
    height=22,
    width=105,
    font=("Consolas", 10),
    bg="#1e293b",
    fg="white",
    insertbackground="white",
    wrap=tk.WORD
)
results.pack(padx=20, pady=10)


# =====================================
# SCAN FUNCTION
# =====================================

def run_scan():

    value = input_box.get().strip()

    if not value:
        messagebox.showwarning(
            "Missing Input",
            "Please enter an email address or URL."
        )
        return

    scan_button.config(
        state="disabled",
        text="SCANNING..."
    )

    results.delete("1.0", tk.END)
    results.insert(
        tk.END,
        "Investigating input...\nPlease wait for the results."
    )

    threading.Thread(
        target=scan_worker,
        args=(value,),
        daemon=True
    ).start()


def scan_worker(value):

    output = StringIO()

    try:

        with redirect_stdout(output):
            phsishing.scan(value)

        report = output.getvalue()

    except Exception as error:

        report = (
            "SCAN ERROR\n\n"
            + str(error)
        )

    root.after(
        0,
        display_report,
        report
    )


# =====================================
# DISPLAY REPORT
# =====================================

def display_report(report):

    results.delete("1.0", tk.END)
    results.insert(tk.END, report)

    scan_button.config(
        state="normal",
        text="SCAN FOR THREATS"
    )


# =====================================
# SCAN BUTTON
# =====================================

scan_button = tk.Button(
    root,
    text="SCAN FOR THREATS",
    font=("Arial", 14, "bold"),
    bg="#00bcd4",
    fg="#101827",
    padx=35,
    pady=12,
    command=run_scan
)
scan_button.pack(pady=15)


# =====================================
# FOOTER
# =====================================

footer = tk.Label(
    root,
    text="Powered by Python | VirusTotal | DNS | RDAP",
    font=("Arial", 9),
    fg="#94a3b8",
    bg="#101827"
)
footer.pack(pady=10)


root.mainloop()