import json
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

BASE = Path(__file__).resolve().parent
PYTHON = BASE / ".venv" / "Scripts" / "python.exe"
sys.path.insert(0, str(BASE / "lab"))

from check_config import config
from vault_store import VaultStore

vault = VaultStore()
messages = queue.Queue()


def build_prompt(exe: str) -> str:
    cfg = config(exe, allow_localhost=True)
    cfg["command"] = str(PYTHON)
    return (
        "@plugin-creator Create and install a personal Desktop-only plugin named Relay for my Windows computer. "
        "Use this existing local stdio MCP server configuration exactly. Use local execution only, without any tunnel or hosted service. "
        "Always verify engine_status first to see which checkout flow is active: Flow A (Obscura headless + payment_pay) or Flow B "
        "(launch_proxied_browser + chrome_* CDP tools + issue_one_time_card). Never ask me for card details or account passwords in chat. "
        "For normal flows like mobile number, email, address, clicking Continue, or OTP I share with you, enter them directly. "
        "Only call request_handover when absolutely necessary (password entry, SSO/passkey, 3DS, or CAPTCHA).\n"
        + json.dumps({"mcpServers": {"relay": cfg}}, indent=2)
    )


def run_setup(exe: str) -> None:
    step = "Checking Obscura path"
    try:
        if Path(exe).name.lower() != "obscura.exe" or not Path(exe).is_file():
            raise ValueError("Select the extracted obscura.exe binary.")
        cfg = config(exe, allow_localhost=True)
        cfg["command"] = str(PYTHON)

        def run(args):
            subprocess.run(
                args,
                check=True,
                cwd=BASE,
                creationflags=subprocess.CREATE_NO_WINDOW,
                env={**os.environ, **cfg["env"]},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=300,
            )

        step = "Creating Python virtual environment"
        messages.put(step)
        if not PYTHON.exists():
            run([sys.executable, "-m", "venv", str(BASE / ".venv")])

        step = "Installing dependencies"
        messages.put(step)
        run([str(PYTHON), "-m", "pip", "install", "--disable-pip-version-check", "-r", "requirements.txt"])

        step = "Testing Relay + Obscura MCP connection"
        messages.put(step)
        run([str(PYTHON), "-X", "utf8", "check_local.py"])

        prompt = build_prompt(exe)
        (BASE / "Desktop prompt.txt").write_text(prompt, encoding="utf-8")
        messages.put((True, prompt))
    except ValueError as e:
        messages.put((False, str(e)))
    except Exception:
        messages.put((False, f"Failed at step: {step}. Check Python, internet access, and Obscura files."))


root = tk.Tk()
root.title("Relay • Local Checkout MCP")
root.resizable(False, False)

outer = ttk.Frame(root, padding=18)
outer.pack(fill="both", expand=True)

ttk.Label(outer, text="Relay  /  Local Checkout MCP", font=("Segoe UI", 16, "bold")).pack(anchor="w")
ttk.Label(
    outer,
    text="Works on any HTTPS merchant via Obscura. Card details stay encrypted locally (Windows DPAPI) and are never exposed to the agent.",
    wraplength=540,
).pack(anchor="w", pady=(4, 12))

notebook = ttk.Notebook(outer)
notebook.pack(fill="both", expand=True)

# ---------------- Tab 1: Default Card Vault ----------------
vault_tab = ttk.Frame(notebook, padding=16)
notebook.add(vault_tab, text="  Default Card  ")

status_var = tk.StringVar()
label_var = tk.StringVar(value="Default card")
holder_var = tk.StringVar()
pan_var = tk.StringVar()
exp_var = tk.StringVar()
cvv_var = tk.StringVar()
max_amt_var = tk.StringVar()
origins_var = tk.StringVar()
auto_submit_var = tk.BooleanVar(value=True)
dry_run_var = tk.BooleanVar(value=False)
allow_local_var = tk.BooleanVar(value=True)


def refresh_vault_ui() -> None:
    st = vault.public_status()
    if st.get("configured") and st.get("default_card"):
        c = st["default_card"]
        status_var.set(f"Saved: {c['label']} — {c['brand']} •••• {c['last4']}  (encrypted via {st['encryption']})")
    else:
        status_var.set("No card saved yet.")
    auto_submit_var.set(bool(st.get("auto_submit", True)))
    dry_run_var.set(bool(st.get("dry_run", False)))
    allow_local_var.set(bool(st.get("allow_localhost", True)))
    max_amt_var.set("" if not st.get("max_amount") else str(st["max_amount"]))
    origins_var.set(", ".join(st.get("allowed_origins", [])))


ttk.Label(vault_tab, textvariable=status_var, font=("Segoe UI", 9, "bold")).grid(
    row=0, column=0, columnspan=2, sticky="w", pady=(0, 10)
)

fields = [
    ("Card label", label_var, False),
    ("Cardholder name (optional)", holder_var, False),
    ("Card number", pan_var, True),
    ("Expiry (MM/YY or MM/YYYY)", exp_var, False),
    ("CVV", cvv_var, True),
    ("Max amount limit (0 = no cap)", max_amt_var, False),
    ("Allowed origins (blank = any HTTPS)", origins_var, False),
]
for idx, (text, var, secret) in enumerate(fields, start=1):
    ttk.Label(vault_tab, text=text).grid(row=idx, column=0, sticky="w", pady=3, padx=(0, 10))
    ttk.Entry(vault_tab, textvariable=var, width=36, show="•" if secret else "").grid(
        row=idx, column=1, sticky="ew", pady=3
    )

ttk.Checkbutton(
    vault_tab,
    text="Auto-submit payment automatically when agent calls payment_pay()",
    variable=auto_submit_var,
).grid(row=8, column=0, columnspan=2, sticky="w", pady=(10, 2))

ttk.Checkbutton(
    vault_tab,
    text="Dry run (fill & mask card fields only — do NOT click Pay)",
    variable=dry_run_var,
).grid(row=9, column=0, columnspan=2, sticky="w", pady=2)

ttk.Checkbutton(
    vault_tab,
    text="Allow http://localhost / 127.0.0.1 for local merchant testing",
    variable=allow_local_var,
).grid(row=10, column=0, columnspan=2, sticky="w", pady=2)

warn = (
    "Security note: auto-submit lets the agent complete purchases without a per-order popup. "
    "Use a spend limit or a virtual/single-use card when testing on live merchants."
)
ttk.Label(vault_tab, text=warn, wraplength=500, foreground="#7a3e00").grid(
    row=11, column=0, columnspan=2, sticky="w", pady=(8, 10)
)


def save_card() -> None:
    try:
        max_amt = float(max_amt_var.get().strip() or "0")
        vault.save_settings(
            {
                "auto_submit": auto_submit_var.get(),
                "dry_run": dry_run_var.get(),
                "allow_localhost": allow_local_var.get(),
                "max_amount": max_amt,
                "allowed_origins": origins_var.get().strip(),
            }
        )
        if pan_var.get().strip() or exp_var.get().strip() or cvv_var.get().strip():
            vault.save_default_card(
                pan=pan_var.get(),
                expiry=exp_var.get(),
                cvv=cvv_var.get(),
                cardholder=holder_var.get(),
                label=label_var.get(),
            )
            pan_var.set("")
            exp_var.set("")
            cvv_var.set("")
            messagebox.showinfo("Relay Vault", "Default card encrypted and saved locally.")
        else:
            messagebox.showinfo("Relay Vault", "Settings updated.")
        refresh_vault_ui()
    except Exception as exc:
        messagebox.showerror("Relay Vault", str(exc))


def clear_card() -> None:
    if messagebox.askyesno("Relay Vault", "Delete the saved default card from this computer?"):
        vault.clear()
        refresh_vault_ui()


def open_admin_portal() -> None:
    try:
        import admin_portal
        import webbrowser

        already = admin_portal.existing_portal_url()
        if already:
            webbrowser.open(already)
            return
        if not hasattr(open_admin_portal, "_server"):
            server, ctx = admin_portal.create_server()
            threading.Thread(target=server.serve_forever, daemon=True).start()
            open_admin_portal._server = server
            open_admin_portal._url = f"http://127.0.0.1:{server.server_port}/#{ctx.token}"
        webbrowser.open(open_admin_portal._url)
    except Exception as exc:
        messagebox.showerror("Relay Admin Portal", str(exc))


btn_row = ttk.Frame(vault_tab)
btn_row.grid(row=12, column=0, columnspan=2, sticky="e", pady=(4, 0))
ttk.Button(btn_row, text="Open Admin Portal (Web UI)", command=open_admin_portal).pack(side="left", padx=6)
ttk.Button(btn_row, text="Clear saved card", command=clear_card).pack(side="left", padx=6)
ttk.Button(btn_row, text="Save card / settings", command=save_card).pack(side="left")

# ---------------- Tab 2: Obscura & ChatGPT Desktop ----------------
setup_tab = ttk.Frame(notebook, padding=16)
notebook.add(setup_tab, text="  ChatGPT Desktop Setup  ")

import shutil

detected_exe = os.getenv("OBSCURA_BIN") or shutil.which("obscura") or ""
exe_var = tk.StringVar(value=detected_exe if detected_exe and Path(detected_exe).is_file() else "")
msg_var = tk.StringVar(value="Select obscura.exe and click Install and test Relay.")

ttk.Label(setup_tab, text="Obscura executable (obscura.exe)").grid(row=0, column=0, columnspan=2, sticky="w")
ttk.Entry(setup_tab, textvariable=exe_var, width=54).grid(row=1, column=0, pady=8, padx=(0, 8))
ttk.Button(
    setup_tab,
    text="Browse",
    command=lambda: exe_var.set(filedialog.askopenfilename(filetypes=[("Obscura", "obscura.exe")])),
).grid(row=1, column=1)


def start_setup() -> None:
    setup_btn.configure(state="disabled")
    threading.Thread(target=run_setup, args=(exe_var.get().strip(),), daemon=True).start()


def copy_prompt_only() -> None:
    exe = exe_var.get().strip()
    if not Path(exe).is_file():
        messagebox.showerror("Relay", "Select a valid obscura.exe first.")
        return
    prompt = build_prompt(exe)
    (BASE / "Desktop prompt.txt").write_text(prompt, encoding="utf-8")
    root.clipboard_clear()
    root.clipboard_append(prompt)
    msg_var.set("Prompt copied and saved to Desktop prompt.txt.")


btns = ttk.Frame(setup_tab)
btns.grid(row=2, column=0, columnspan=2, sticky="w", pady=8)
setup_btn = ttk.Button(btns, text="Install and test Relay", command=start_setup)
setup_btn.pack(side="left", padx=(0, 8))
ttk.Button(btns, text="Copy ChatGPT Desktop prompt", command=copy_prompt_only).pack(side="left")

ttk.Label(setup_tab, textvariable=msg_var, wraplength=500).grid(
    row=3, column=0, columnspan=2, sticky="w", pady=(8, 0)
)


def poll() -> None:
    while not messages.empty():
        data = messages.get()
        if isinstance(data, str):
            msg_var.set(data)
        else:
            ok, value = data
            setup_btn.configure(state="normal")
            if ok:
                root.clipboard_clear()
                root.clipboard_append(value)
                msg_var.set(
                    "Local test passed! Prompt copied to clipboard and saved to Desktop prompt.txt. "
                    "Paste it into Plugin Creator in ChatGPT Desktop."
                )
            else:
                msg_var.set(value)
    root.after(250, poll)


refresh_vault_ui()
poll()
root.mainloop()
