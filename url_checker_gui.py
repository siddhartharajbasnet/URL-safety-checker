# url_checker_gui.py
# Siddhartha Raj Basnet | Student ID:260120 | Coventry ID: 17618607  | ST4017CMD | July 2026

import re
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from urllib.parse import urlparse

WEIGHTS = {
    "ip_address_host":     3,
    "no_https":            2,
    "at_symbol":           3,
    "many_subdomains":     2,
    "url_shortener":       2,
    "suspicious_keywords": 2,
    "long_url":            1,
    "many_hyphens":        1,
    "suspicious_tld":      2,
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co",
    "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"
}

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "update", "secure", "account",
    "bank", "confirm", "signin", "password", "billing"
}

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club"
}

IP_PATTERN = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")

# Colour-coded by severity so results are scannable at a glance
VERDICT_COLOURS = {
    "SAFE":       "#2ecc71",
    "LOW RISK":   "#f39c12",
    "SUSPICIOUS": "#e67e22",
    "DANGEROUS":  "#e74c3c",
}

BG       = "#1a1a2e"
PANEL    = "#16213e"
ACCENT   = "#0f3460"
TEXT     = "#e0e0e0"
ENTRY_BG = "#0d1b2a"
CYAN     = "#00d4ff"


def is_ip(host):
    return bool(IP_PATTERN.match(host))


def check_url(url):
    flags = []
    target = url if "://" in url else "http://" + url
    parsed = urlparse(target)
    host = parsed.hostname or ""

    if is_ip(host):
        flags.append(("IP address used as hostname", WEIGHTS["ip_address_host"]))
    if parsed.scheme != "https":
        flags.append(("No HTTPS", WEIGHTS["no_https"]))
    if "@" in url:
        flags.append(("@ symbol present", WEIGHTS["at_symbol"]))
    if host.count(".") > 3:
        flags.append(("Excessive subdomains", WEIGHTS["many_subdomains"]))
    if any(s in host for s in SHORTENERS):
        flags.append(("Known URL shortener", WEIGHTS["url_shortener"]))
    if any(w in url.lower() for w in SUSPICIOUS_KEYWORDS):
        flags.append(("Suspicious keyword in URL", WEIGHTS["suspicious_keywords"]))
    if len(url) > 75:
        flags.append(("Unusually long URL", WEIGHTS["long_url"]))
    if host.count("-") >= 2:
        flags.append(("Multiple hyphens in domain", WEIGHTS["many_hyphens"]))
    if any(host.endswith(t) for t in SUSPICIOUS_TLDS):
        flags.append(("Suspicious TLD", WEIGHTS["suspicious_tld"]))

    score = sum(pts for _, pts in flags)

    if score == 0:       v = "SAFE"
    elif score <= 4:     v = "LOW RISK"
    elif score <= 8:     v = "SUSPICIOUS"
    else:                v = "DANGEROUS"

    return {"url": url, "host": host, "flags": flags, "score": score, "verdict": v}


class App:
    def __init__(self, root):
        self.root = root
        self.root.title("URL Safety Checker")
        self.root.geometry("860x680")
        self.root.configure(bg=BG)
        self.history = []
        self.batch_path = None
        self._build()

    def _build(self):
        # Header
        bar = tk.Frame(self.root, bg=ACCENT, pady=12)
        bar.pack(fill="x")
        tk.Label(bar, text="URL Safety / Reputation Checker",
                 font=("Helvetica", 18, "bold"), bg=ACCENT, fg=CYAN).pack()
        tk.Label(bar, text="Check if a URL is safe before you click it",
                 font=("Helvetica", 10), bg=ACCENT, fg=TEXT).pack()

        # Single URL row
        box = tk.LabelFrame(self.root, text=" Single URL ",
                            font=("Helvetica", 10, "bold"),
                            bg=BG, fg=CYAN, padx=12, pady=10)
        box.pack(fill="x", padx=16, pady=(14, 4))
        row = tk.Frame(box, bg=BG)
        row.pack(fill="x")

        tk.Label(row, text="URL:", font=("Helvetica", 10),
                 bg=BG, fg=TEXT, width=5).pack(side="left")
        self.entry = tk.Entry(row, font=("Courier", 11),
                              bg=ENTRY_BG, fg=TEXT,
                              insertbackground=TEXT, relief="flat", bd=6)
        self.entry.pack(side="left", fill="x", expand=True, padx=(4, 8))
        # Enter key triggers the same action as the button
        self.entry.bind("<Return>", lambda _: self.run_single())
        tk.Button(row, text="  Analyse  ", command=self.run_single,
                  bg=CYAN, fg="#000", font=("Helvetica", 10, "bold"),
                  relief="flat", cursor="hand2", padx=10).pack(side="left")

        # Batch row
        bx = tk.LabelFrame(self.root, text=" Batch from File ",
                            font=("Helvetica", 10, "bold"),
                            bg=BG, fg=CYAN, padx=12, pady=10)
        bx.pack(fill="x", padx=16, pady=4)
        brow = tk.Frame(bx, bg=BG)
        brow.pack(fill="x")
        self.file_lbl = tk.StringVar(value="No file selected")
        tk.Label(brow, textvariable=self.file_lbl, font=("Helvetica", 9),
                 bg=BG, fg="#aaa", width=50, anchor="w").pack(side="left", padx=(0, 8))
        tk.Button(brow, text="Browse", command=self.browse,
                  bg=ACCENT, fg="white", font=("Helvetica", 9),
                  relief="flat", cursor="hand2", padx=8).pack(side="left", padx=4)
        tk.Button(brow, text="Run Batch", command=self.run_batch,
                  bg="#1a5276", fg="white", font=("Helvetica", 9, "bold"),
                  relief="flat", cursor="hand2", padx=8).pack(side="left", padx=4)

        # Verdict banner
        vf = tk.Frame(self.root, bg=BG)
        vf.pack(fill="x", padx=16, pady=(8, 2))
        self.verdict_lbl = tk.Label(vf, text="", font=("Helvetica", 14, "bold"),
                                    bg=BG, fg=TEXT, anchor="center")
        self.verdict_lbl.pack(fill="x")
        self.score_lbl = tk.Label(vf, text="", font=("Helvetica", 10), bg=BG, fg=TEXT)
        self.score_lbl.pack()

        # Log area
        lf = tk.LabelFrame(self.root, text=" Results ",
                            font=("Helvetica", 10, "bold"),
                            bg=BG, fg=CYAN, padx=8, pady=8)
        lf.pack(fill="both", expand=True, padx=16, pady=4)
        self.log = tk.Text(lf, font=("Courier", 10), bg=PANEL, fg=TEXT,
                           relief="flat", state="disabled", wrap="word")
        self.log.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(lf, command=self.log.yview)
        sb.pack(side="right", fill="y")
        self.log.configure(yscrollcommand=sb.set)

        self.log.tag_configure("safe",       foreground="#2ecc71", font=("Courier", 10, "bold"))
        self.log.tag_configure("low_risk",   foreground="#f39c12", font=("Courier", 10, "bold"))
        self.log.tag_configure("suspicious", foreground="#e67e22", font=("Courier", 10, "bold"))
        self.log.tag_configure("dangerous",  foreground="#e74c3c", font=("Courier", 10, "bold"))
        self.log.tag_configure("flag",       foreground="#e74c3c")
        self.log.tag_configure("head",       foreground=CYAN, font=("Courier", 10, "bold"))
        self.log.tag_configure("dim",        foreground="#888")

        # Toolbar
        tb = tk.Frame(self.root, bg=ACCENT, pady=6)
        tb.pack(fill="x", side="bottom")
        tk.Button(tb, text="Clear", command=self.clear,
                  bg="#555", fg="white", font=("Helvetica", 9),
                  relief="flat", cursor="hand2", padx=10).pack(side="left", padx=8)
        tk.Button(tb, text="Export (.txt)", command=self.export,
                  bg=ACCENT, fg="white", font=("Helvetica", 9, "bold"),
                  relief="flat", cursor="hand2", padx=10).pack(side="left", padx=4)
        tk.Button(tb, text="Exit", command=self.root.destroy,
                  bg="#c0392b", fg="white", font=("Helvetica", 9, "bold"),
                  relief="flat", cursor="hand2", padx=10).pack(side="right", padx=8)
        self.status = tk.StringVar(value="Ready")
        tk.Label(tb, textvariable=self.status, font=("Helvetica", 9),
                 bg=ACCENT, fg=TEXT).pack(side="right", padx=16)

    def run_single(self):
        url = self.entry.get().strip()
        if not url:
            messagebox.showwarning("Missing URL", "Enter a URL first.")
            return
        result = check_url(url)
        self._update_banner(result)
        self._write(result)
        self.history.append(result)
        self.status.set(f"{result['verdict']}  —  score {result['score']}")

    def browse(self):
        path = filedialog.askopenfilename(
            title="Select URL list",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        if path:
            self.batch_path = path
            # Show just the filename, the full path is stored separately
            self.file_lbl.set(path.split("/")[-1])

    def run_batch(self):
        if not self.batch_path:
            messagebox.showwarning("No file", "Browse for a file first.")
            return
        try:
            with open(self.batch_path) as f:
                urls = [l.strip() for l in f if l.strip()]
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return
        if not urls:
            messagebox.showinfo("Empty", "No URLs found in that file.")
            return

        self._log(f"\n{'='*56}\n  BATCH — {len(urls)} URLs\n{'='*56}\n", "head")
        tally = {"SAFE": 0, "LOW RISK": 0, "SUSPICIOUS": 0, "DANGEROUS": 0}
        for url in urls:
            r = check_url(url)
            self._write(r)
            self.history.append(r)
            tally[r["verdict"]] += 1

        self._log(f"\n{'─'*56}\n  SUMMARY\n{'─'*56}\n", "head")
        for v, n in tally.items():
            self._log(f"  {v:<12} : {n}\n", v.lower().replace(" ", "_"))
        self._log(f"{'='*56}\n", "head")

        # Banner shows most severe result from the batch
        worst = next(v for v in ["DANGEROUS","SUSPICIOUS","LOW RISK","SAFE"] if tally[v])
        col = VERDICT_COLOURS[worst]
        self.verdict_lbl.config(
            text=f"  Batch done — worst: {worst}  ",
            bg=col, fg="#000" if worst in ("SAFE","LOW RISK") else "#fff"
        )
        self.score_lbl.config(text="", fg=TEXT)
        self.status.set(f"Batch done — {len(urls)} URLs")

    def clear(self):
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")
        self.verdict_lbl.config(text="", bg=BG)
        self.score_lbl.config(text="")
        self.history.clear()
        self.status.set("Cleared")

    def export(self):
        if not self.history:
            messagebox.showinfo("Nothing to export", "Run a check first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt")],
            title="Save results"
        )
        if not path:
            return
        with open(path, "w") as f:
            for r in self.history:
                f.write(f"URL     : {r['url']}\n")
                f.write(f"Host    : {r['host']}\n")
                f.write(f"Score   : {r['score']}\n")
                f.write(f"Verdict : {r['verdict']}\n")
                for reason, pts in r["flags"]:
                    f.write(f"  - {reason} (+{pts})\n")
                if not r["flags"]:
                    f.write("  No flags\n")
                f.write("-" * 54 + "\n")
        messagebox.showinfo("Saved", f"Saved to:\n{path}")

    def _update_banner(self, result):
        v = result["verdict"]
        col = VERDICT_COLOURS[v]
        icons = {"SAFE":"✅","LOW RISK":"⚠️","SUSPICIOUS":"🔶","DANGEROUS":"🚨"}
        self.verdict_lbl.config(
            text=f"  {icons[v]}  {v}  ",
            bg=col, fg="#000" if v in ("SAFE","LOW RISK") else "#fff"
        )
        self.score_lbl.config(
            text=f"Score: {result['score']}  |  {result['host']}",
            fg=col
        )

    def _write(self, result):
        v = result["verdict"]
        tag = v.lower().replace(" ", "_")
        self._log(f"\n{'─'*56}\n", "dim")
        self._log(" URL     : ", "head")
        self._log(f"{result['url']}\n", "dim")
        self._log(f" Host    : {result['host']}\n", "dim")
        self._log(f" Score   : {result['score']}   Verdict: ", "dim")
        self._log(f"{result['verdict']}\n", tag)
        if result["flags"]:
            self._log(" Flags:\n", "dim")
            for reason, pts in result["flags"]:
                self._log(f"   ✗  {reason} (+{pts})\n", "flag")
        else:
            self._log(" No flags — looks clean\n", "safe")

    def _log(self, text, tag=None):
        self.log.configure(state="normal")
        self.log.insert("end", text, tag) if tag else self.log.insert("end", text)
        self.log.see("end")
        self.log.configure(state="disabled")


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
    