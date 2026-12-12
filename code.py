import socket
import tkinter as tk
from tkinter import ttk, messagebox
from datetime import datetime


NODES = [
    {
        "id": "NODE-01",
        "name": "DMZ-Web-Portal",
        "zone": "DMZ",
        "host": "127.0.0.1",
        "ports": [80, 443, 8080],
        "risk_base": "Medium",
        "exposure": "Cleartext HTTP / unencrypted listener if TLS is not enforced.",
        "control": "Redirect HTTP (80/8080) to HTTPS (443) and restrict admin access.",
        "mitigated": False,
    },
    {
        "id": "NODE-02",
        "name": "Internal-App-Server",
        "zone": "Internal LAN",
        "host": "127.0.0.1",
        "ports": [22, 8000, 9000],
        "risk_base": "High",
        "exposure": "Internal application or SSH service exposed without strict allow-listing.",
        "control": "Enforce key-based SSH, firewall subnet allow-lists, and audit logging.",
        "mitigated": False,
    },
    {
        "id": "NODE-03",
        "name": "Corporate-DB-Store",
        "zone": "Restricted Data",
        "host": "127.0.0.1",
        "ports": [3306, 5432],
        "risk_base": "Critical",
        "exposure": "Database port reachable outside dedicated application tier.",
        "control": "Isolate DB tier, block direct external/LAN access, encrypt storage/transit.",
        "mitigated": False,
    },
]


def check_tcp_port(host, port, timeout=0.4):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((host, port)) == 0
    except OSError:
        return False


class CorpNetworkLabApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Corporate Network Security & Port Posture Simulator")
        self.root.geometry("920x580")
        self.root.configure(bg="#0f172a")

        self.nodes = [dict(n, ports=list(n["ports"])) for n in NODES]
        self.selected_index = 0

        self._build_styles()
        self._build_layout()
        self._load_node_details(0)

    def _build_styles(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("Card.TFrame", background="#1e293b")
        style.configure("Title.TLabel", background="#0f172a", foreground="#f8fafc", font=("Segoe UI", 15, "bold"))
        style.configure("Sub.TLabel", background="#0f172a", foreground="#94a3b8", font=("Segoe UI", 9))
        style.configure("CardTitle.TLabel", background="#1e293b", foreground="#e2e8f0", font=("Segoe UI", 11, "bold"))
        style.configure("Body.TLabel", background="#1e293b", foreground="#cbd5e1", font=("Segoe UI", 9))
        style.configure("Accent.TButton", font=("Segoe UI", 9, "bold"), padding=6)

    def _build_layout(self):
        # Top Header
        header = tk.Frame(self.root, bg="#0f172a", padx=16, pady=10)
        header.pack(fill="x")
        ttk.Label(header, text="Simulated Corporate Network — Port Security & Risk Lab", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            header,
            text="Authorized local simulation for architecture review, port exposure checks, risk assessment, and defensive controls",
            style="Sub.TLabel",
        ).pack(anchor="w")

        # Main Split Container
        main = tk.Frame(self.root, bg="#0f172a", padx=16, pady=6)
        main.pack(fill="both", expand=True)

        # Left Panel: Network Zones & Assets
        left = ttk.Frame(main, style="Card.TFrame", padding=12)
        left.pack(side="left", fill="y", padx=(0, 10))
        left.configure(width=250)

        ttk.Label(left, text="Corporate Network Assets", style="CardTitle.TLabel").pack(anchor="w", pady=(0, 8))

        self.node_listbox = tk.Listbox(
            left,
            bg="#0f172a",
            fg="#f8fafc",
            selectbackground="#2563eb",
            selectforeground="#ffffff",
            font=("Segoe UI", 10),
            relief="flat",
            height=8,
            exportselection=False,
        )
        self.node_listbox.pack(fill="x", pady=(0, 10))
        for n in self.nodes:
            self.node_listbox.insert("end", f"[{n['zone']}] {n['name']}")
        self.node_listbox.bind("<<ListboxSelect>>", self._on_node_select)

        ttk.Button(left, text="Check Selected Node Ports", style="Accent.TButton", command=self._scan_selected).pack(fill="x", pady=3)
        ttk.Button(left, text="Check All Lab Nodes", style="Accent.TButton", command=self._scan_all).pack(fill="x", pady=3)
        ttk.Button(left, text="Toggle Defensive Control", style="Accent.TButton", command=self._toggle_control).pack(fill="x", pady=3)
        ttk.Button(left, text="Export Lab Report (.txt)", style="Accent.TButton", command=self._export_report).pack(fill="x", pady=(10, 3))

        # Right Panel: Node Details + Port Table + Log
        right = tk.Frame(main, bg="#0f172a")
        right.pack(side="left", fill="both", expand=True)

        info_card = ttk.Frame(right, style="Card.TFrame", padding=12)
        info_card.pack(fill="x", pady=(0, 10))

        self.lbl_node_header = ttk.Label(info_card, text="", style="CardTitle.TLabel")
        self.lbl_node_header.pack(anchor="w")

        self.lbl_risk_status = ttk.Label(info_card, text="", style="Body.TLabel")
        self.lbl_risk_status.pack(anchor="w", pady=(4, 2))

        self.lbl_exposure = ttk.Label(info_card, text="", style="Body.TLabel", wraplength=580)
        self.lbl_exposure.pack(anchor="w", pady=2)

        self.lbl_control = ttk.Label(info_card, text="", style="Body.TLabel", wraplength=580)
        self.lbl_control.pack(anchor="w", pady=2)

        # Port Security Table
        table_card = ttk.Frame(right, style="Card.TFrame", padding=12)
        table_card.pack(fill="both", expand=True)

        ttk.Label(table_card, text="Port Security Posture", style="CardTitle.TLabel").pack(anchor="w", pady=(0, 6))

        columns = ("port", "protocol_hint", "state", "security_note")
        self.tree = ttk.Treeview(table_card, columns=columns, show="headings", height=6)
        self.tree.heading("port", text="TCP Port")
        self.tree.heading("protocol_hint", text="Common Service")
        self.tree.heading("state", text="Port State")
        self.tree.heading("security_note", text="Security & Hardening Guidance")

        self.tree.column("port", width=80, anchor="center")
        self.tree.column("protocol_hint", width=130, anchor="w")
        self.tree.column("state", width=110, anchor="center")
        self.tree.column("security_note", width=310, anchor="w")
        self.tree.pack(fill="both", expand=True)

        # Activity Output Box
        ttk.Label(table_card, text="Assessment & Control Log", style="CardTitle.TLabel").pack(anchor="w", pady=(10, 4))
        self.log_text = tk.Text(
            table_card,
            bg="#0f172a",
            fg="#cbd5e1",
            font=("Consolas", 9),
            height=7,
            relief="flat",
            wrap="word",
        )
        self.log_text.pack(fill="x")
        self._log("Ready. Select an asset and click 'Check Selected Node Ports' to inspect local TCP port status.")

    def _service_hint(self, port):
        hints = {
            22: ("SSH", "Restrict to admin jump host; disable password login."),
            80: ("HTTP", "Unencrypted web traffic; prefer TLS redirect."),
            443: ("HTTPS", "Encrypted web channel; verify strong TLS config."),
            3306: ("MySQL", "Keep off general LAN; allow app tier only."),
            5432: ("PostgreSQL", "Restrict to authorized backend connections."),
            8000: ("Dev/App HTTP", "Avoid leaving unauthenticated dev ports exposed."),
            8080: ("Alt HTTP/Proxy", "Verify access control and TLS termination."),
            9000: ("Internal Service", "Audit necessity and bind to internal interface."),
        }
        return hints.get(port, ("Custom Service", "Confirm business need and restrict access."))

    def _effective_risk(self, node):
        if node["mitigated"]:
            return "Low (Mitigated)"
        return node["risk_base"]

    def _log(self, msg):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_text.insert("end", f"[{ts}] {msg}\n")
        self.log_text.see("end")

    def _on_node_select(self, _event):
        sel = self.node_listbox.curselection()
        if sel:
            self.selected_index = sel[0]
            self._load_node_details(self.selected_index)

    def _load_node_details(self, idx):
        node = self.nodes[idx]
        self.node_listbox.selection_clear(0, "end")
        self.node_listbox.selection_set(idx)

        self.lbl_node_header.config(text=f"{node['id']} — {node['name']}  |  Zone: {node['zone']}  |  Target: {node['host']}")
        self.lbl_risk_status.config(
            text=f"Risk Rating: {self._effective_risk(node)}   |   Defensive Control Active: {'Yes' if node['mitigated'] else 'No'}"
        )
        self.lbl_exposure.config(text=f"Potential Exposure: {node['exposure']}")
        self.lbl_control.config(text=f"Recommended Control: {node['control']}")

        for row in self.tree.get_children():
            self.tree.delete(row)

        for p in node["ports"]:
            svc, note = self._service_hint(p)
            if node["mitigated"]:
                note = f"Control applied: {note}"
            self.tree.insert("", "end", values=(p, svc, "Not Checked", note))

    def _scan_node(self, idx):
        node = self.nodes[idx]
        open_ports = []
        for row in self.tree.get_children():
            self.tree.delete(row)

        for p in node["ports"]:
            is_open = check_tcp_port(node["host"], p)
            state = "OPEN" if is_open else "CLOSED"
            if is_open:
                open_ports.append(p)
            svc, note = self._service_hint(p)
            if node["mitigated"]:
                note = f"Mitigated: {note}"
            self.tree.insert("", "end", values=(p, svc, state, note))

        self._log(
            f"Checked {node['name']} ({node['host']}) -> Open ports: {open_ports if open_ports else 'None'} | Risk: {self._effective_risk(node)}"
        )

    def _scan_selected(self):
        self._load_node_details(self.selected_index)
        self._scan_node(self.selected_index)

    def _scan_all(self):
        for idx in range(len(self.nodes)):
            self.selected_index = idx
            self._load_node_details(idx)
            self._scan_node(idx)

    def _toggle_control(self):
        node = self.nodes[self.selected_index]
        node["mitigated"] = not node["mitigated"]
        self._load_node_details(self.selected_index)
        self._log(
            f"Toggled defensive control on {node['name']} -> {'Enabled (Risk lowered)' if node['mitigated'] else 'Disabled'}"
        )

    def _export_report(self):
        filename = "corp_network_lab_report.txt"
        lines = [
            "CORPORATE NETWORK PORT SECURITY & RISK ASSESSMENT REPORT",
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "=" * 60,
        ]
        for n in self.nodes:
            open_now = [p for p in n["ports"] if check_tcp_port(n["host"], p)]
            lines.append(f"\nAsset: {n['name']} ({n['id']}) | Zone: {n['zone']}")
            lines.append(f"Effective Risk: {self._effective_risk(n)}")
            lines.append(f"Open Ports (local check): {open_now if open_now else 'None'}")
            lines.append(f"Exposure: {n['exposure']}")
            lines.append(f"Control: {n['control']}")

        with open(filename, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

        self._log(f"Exported report to {filename}")
        messagebox.showinfo("Report Saved", f"Saved report to {filename}")


if __name__ == "__main__":
    root = tk.Tk()
    app = CorpNetworkLabApp(root)
    root.mainloop()