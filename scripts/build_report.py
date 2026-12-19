import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import numpy as np
from docx import Document
from docx.shared import Inches, Pt, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = ROOT.parent
RESULTS = json.loads((ROOT / "benchmarks" / "results.json").read_text(encoding="utf-8"))
OUT_DOCX = WORKSPACE_ROOT / "Bao_Cao_BTL_Croc_QUIC.docx"
CHARTS_DIR = ROOT / "charts"


def generate_sequence_diagram() -> Path:
    """Tạo sơ đồ tuần tự kiến trúc QUIC + Overlapped STUN + Hot Migration sắc nét."""
    out_path = CHARTS_DIR / "fig2_architecture_sequence.png"
    plt.rcParams["font.family"] = ["Segoe UI", "Arial", "DejaVu Sans"]
    fig, ax = plt.subplots(figsize=(10.5, 6.8), dpi=200)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 100)
    ax.axis("off")

    # Title
    ax.text(50, 97, "SƠ ĐỒ TUẦN TỰ GIAO THỨC CROC --transport auto-quic / quic (DUAL-STACK + 0-RTT + MIGRATION)",
            ha="center", va="center", fontsize=10.5, fontweight="bold", color="#1F4E79")

    # Lifeline boxes
    actors = [
        (16, "SENDER\n(croc send --transport auto-quic)", "#1F4E79"),
        (50, "RELAY / 2×STUN\n(TCP Signaling + STUN v4/v6)", "#595959"),
        (84, "RECEIVER\n(croc <code>)", "#1E7145"),
    ]
    for x, label, color in actors:
        box = FancyBboxPatch((x - 13.5, 86.5), 27, 7.2, boxstyle="round,pad=0.6,rounding_size=1.2",
                             facecolor=color, edgecolor=color, linewidth=1.2)
        ax.add_patch(box)
        ax.text(x, 90.1, label, ha="center", va="center", fontsize=8.2, fontweight="bold", color="white")
        ax.plot([x, x], [5, 86.2], linestyle="--", color="#999999", linewidth=1.1, zorder=0)

    def arrow(x1, x2, y, text, color="#1F4E79", ls="-", dy=1.4):
        ax.annotate("", xy=(x2, y), xytext=(x1, y),
                    arrowprops=dict(arrowstyle="-|>", color=color, lw=1.6, linestyle=ls))
        xm = (x1 + x2) / 2
        ax.text(xm, y + dy, text, ha="center", va="bottom", fontsize=7.6, fontweight="bold",
                color=color, bbox=dict(boxstyle="round,pad=0.18", fc="white", ec="none", alpha=0.85))

    def note(x, y, text, bg="#EBF3FA", ec="#1F4E79", w=28, h=5.2):
        box = FancyBboxPatch((x - w/2, y - h/2), w, h, boxstyle="round,pad=0.4,rounding_size=0.8",
                             facecolor=bg, edgecolor=ec, linewidth=1.0)
        ax.add_patch(box)
        ax.text(x, y, text, ha="center", va="center", fontsize=7.1, color="#1A1A1A")

    # Phase 1: Overlapped Prepare & PAKE
    note(16, 80.5, "1. Chạy nền PrepareSocket()\nDual-Stack UDP 8MB + 2×STUN + ECDSA", bg="#E8F1FA", ec="#1F4E79")
    arrow(16, 50, 73.5, "2a. Tham gia phòng + PAKE (p256) [quicPrefer]", color="#1F4E79")
    arrow(84, 50, 69.0, "2b. Nhận TypePAKE -> đồng bộ khóa c.Key", color="#1E7145")
    note(84, 62.5, "3. Chạy nền PrepareSocket()\nDual-Stack UDP + 2×STUN (song song PAKE)", bg="#E9F7EF", ec="#1E7145")

    # Phase 2: Authenticated QUIC Offer & Hole Punching
    arrow(16, 84, 54.0, "4. TypeTailcatOffer: CROC-QUIC-1 (LAN v4/v6 + STUN + SymNAT + CertSHA256 + HMAC)", color="#0B5394")
    arrow(84, 16, 46.5, "5. Verify HMAC -> TypeTailcatStatus: ready|<Receiver Endpoints + SymNAT + HMAC>", color="#1E7145")
    arrow(16, 84, 39.5, "6a. PunchPeers(): bắn gói UDP mở bảng NAT (hủy theo context)", color="#C55A11", ls="--")
    arrow(84, 16, 33.5, "6b. DialEarly() (1-RTT / 0-RTT, Dual-Stack IPv4/IPv6) + Cert Pinning SHA-256", color="#1E7145")

    # Phase 3: Native QUIC Streams + Control Stream
    arrow(84, 16, 26.5, "7. Mở 4 Data Streams [0x51, 0..3] + 1 Control Stream [0x43, 0] (Accept song song)", color="#6A1B9A")
    arrow(16, 84, 20.0, "8. TypeTransportSelect('quic') -> Tách TCP Control, truyền P2P trực tiếp qua QUIC", color="#1F4E79")

    # Phase 4: Live Hot/Auto Migration & Smart Fallback
    note(50, 10.5,
         "9a. Hot & Auto Migration: pathMonitorLoop() / Migrate() gọi AddPath -> Probe -> Switch (0 re-PAKE)\n"
         "9b. Double Symmetric NAT / chặn UDP (auto-quic): siết deadline 1.5s–2s -> tự hạ về TCP Relay mượt mà",
         bg="#FFF8E7", ec="#BF9000", w=93, h=8.2)

    plt.tight_layout()
    plt.savefig(out_path, dpi=200, bbox_inches="tight")
    plt.close()
    return out_path


def regenerate_vietnamese_charts():
    """Vẽ lại cả 4 biểu đồ từ benchmarks/results.json bằng tiếng Việt có dấu sắc nét."""
    plt.rcParams["font.family"] = ["Segoe UI", "Arial", "DejaVu Sans"]
    cfgs = RESULTS["configs"]
    w = 0.36

    # Chart 1: Setup Latency
    c1_keys = ["relay_20m", "auto_20m", "local_tcp_20m", "local_quic_20m", "quic_1rtt_20m", "quic_0rtt_20m"]
    c1_labels = ["Relay\n(TCP)", "Auto (<128 MB)\n(TCP)", "--local\nTCP", "--local\nQUIC", "QUIC 1-RTT\n(Overlapped STUN)", "QUIC 0-RTT\n(Overlapped STUN)"]
    c1_med = [cfgs[k]["setup_median_ms"] for k in c1_keys]
    c1_p95 = [cfgs[k]["setup_p95_ms"] for k in c1_keys]
    x = np.arange(len(c1_keys))
    plt.figure(figsize=(9.8, 4.7), dpi=180)
    b1 = plt.bar(x - w/2, c1_med, width=w, label="Trung vị (Median, ms)", color="#2ca02c")
    b2 = plt.bar(x + w/2, c1_p95, width=w, label="Phân vị P95 (ms)", color="#1f77b4")
    plt.xticks(x, c1_labels, fontsize=8.8)
    plt.ylabel("Thời gian từ PAKE hoàn tất → Kênh dữ liệu sẵn sàng (ms)")
    plt.title("Thời gian thiết lập kênh dữ liệu sau PAKE (File 20 MB, N = 10 — Overlapped Prebind)", fontweight="bold")
    plt.grid(axis="y", linestyle="--", alpha=0.4)
    plt.legend()
    for bar in list(b1) + list(b2):
        v = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2, v + max(c1_p95)*0.02, f"{v:.1f}", ha="center", va="bottom", fontsize=8)
    plt.ylim(top=max(c1_p95)*1.18)
    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "chart1_setup_comparison.png")
    plt.close()

    # Chart 2: Throughput 20 MB
    c2_labels = ["Relay TCP", "Auto (<128 MB)", "--local TCP", "--local QUIC", "QUIC 1-RTT", "QUIC 0-RTT"]
    c2_med = [cfgs[k]["tp_median_MBps"] for k in c1_keys]
    c2_wm = [cfgs[k]["wall_median_s"] for k in c1_keys]
    c2_wp = [cfgs[k]["wall_p95_s"] for k in c1_keys]
    colors_c2 = ["#4c78a8", "#6b9ac4", "#4c78a8", "#17becf", "#2ca02c", "#1b7f1b"]
    plt.figure(figsize=(9.5, 4.7), dpi=180)
    bars2 = plt.bar(c2_labels, c2_med, color=colors_c2, width=0.55)
    plt.ylabel("Thông lượng đầu-cuối Trung vị (MB/s) — File 20 MB")
    plt.title("So sánh thông lượng 20 MB trên cùng máy Windows (N = 10, loopback GSO = false)", fontweight="bold")
    plt.grid(axis="y", linestyle="--", alpha=0.4)
    for b, tp, wm, wp in zip(bars2, c2_med, c2_wm, c2_wp):
        plt.text(b.get_x() + b.get_width()/2, tp + max(c2_med)*0.02, f"{tp:.1f} MB/s\n({wm:.2f}s / P95: {wp:.2f}s)",
                 ha="center", va="bottom", fontsize=7.8, fontweight="bold")
    plt.ylim(top=max(c2_med)*1.24)
    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "chart2_throughput_modes.png")
    plt.close()

    # Chart 3: 0-RTT vs 1-RTT across WAN RTTs
    if RESULTS.get("rtt_0rtt_512k"):
        r_labels = [f"{r['rtt_ms']} ms" for r in RESULTS["rtt_0rtt_512k"]]
        r_1rtt = [r["one_rtt_open_ms"] for r in RESULTS["rtt_0rtt_512k"]]
        r_0rtt = [r["zero_rtt_open_ms"] for r in RESULTS["rtt_0rtt_512k"]]
        xr = np.arange(len(r_labels))
        plt.figure(figsize=(8.8, 4.6), dpi=180)
        br1 = plt.bar(xr - w/2, r_1rtt, width=w, label="QUIC 1-RTT (Lần đầu)", color="#1f77b4")
        br2 = plt.bar(xr + w/2, r_0rtt, width=w, label="QUIC 0-RTT (Nối lại cùng --code)", color="#2ca02c")
        plt.xticks(xr, r_labels, fontsize=9.5)
        plt.xlabel("Độ trễ mạng WAN mô phỏng (Simulated RTT)")
        plt.ylabel("Thời gian QUIC Handshake + Mở 4 Streams (ms)")
        plt.title("Hiệu quả giảm đúng ~1 RTT của QUIC 0-RTT Resumption theo độ trễ WAN (N = 5)", fontweight="bold")
        plt.grid(axis="y", linestyle="--", alpha=0.4)
        plt.legend()
        for bar in list(br1) + list(br2):
            v = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2, v + max(r_1rtt)*0.02, f"{v:.1f} ms", ha="center", va="bottom", fontsize=8.3)
        plt.ylim(top=max(max(r_1rtt), 10)*1.20)
        plt.tight_layout()
        plt.savefig(CHARTS_DIR / "chart3_0rtt_vs_1rtt_rtt.png")
        plt.close()

    # Chart 4: WAN Loss + Migration
    wan = RESULTS["wan_2m"]
    w_labels = [f"{x['label']}\n({x['success']}/{x['n']} thành công)" for x in wan]
    w_med = [x["wall_median_s"] for x in wan]
    w_p95 = [x["wall_p95_s"] for x in wan]
    xw = np.arange(len(w_labels))
    plt.figure(figsize=(8.8, 4.6), dpi=180)
    bw1 = plt.bar(xw - w/2, w_med, width=w, label="Trung vị (Median, s)", color="#2ca02c")
    bw2 = plt.bar(xw + w/2, w_p95, width=w, label="Phân vị P95 (s)", color="#9467bd")
    plt.xticks(xw, w_labels, fontsize=9)
    plt.ylabel("Thời gian hoàn tất (giây) — File 2 MB")
    plt.title("Khả năng chịu lỗi QUIC dưới RTT, mất gói một chiều và Hot Migration (N = 10)", fontweight="bold")
    plt.grid(axis="y", linestyle="--", alpha=0.4)
    plt.legend()
    for bar in list(bw1) + list(bw2):
        v = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2, v + max(w_p95)*0.02, f"{v:.2f}s", ha="center", va="bottom", fontsize=8.5)
    plt.ylim(top=max(w_p95)*1.18)
    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "chart3_wan_loss_migration.png")
    plt.close()

    # Chart 5: Thực nghiệm thực địa 2 máy tính Windows thật
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.4, 4.4), dpi=180)
    # Panel 1: 50 MB throughput comparison (croc gốc TCP Relay vs auto-quic P2P vs Offline LAN)
    m_labels = ["croc gốc\n(TCP Relay\n1.getcroc.com)", "auto-quic P2P\n(Public Signaling\n+ UDP trực tiếp)", "auto-quic Offline\n(--local LAN\n0% Internet)"]
    m_tp = [4.3, 19.0, 19.0]
    m_time = ["12s", "2s (4.4x)", "2s (setup 55ms)"]
    m_colors = ["#4c78a8", "#2ca02c", "#17becf"]
    b_m = ax1.bar(m_labels, m_tp, color=m_colors, width=0.52)
    ax1.set_ylabel("Thông lượng thực tế (MB/s) — Tệp 50 MB")
    ax1.set_title("So sánh trực diện trên 2 laptop thật (50 MB)", fontweight="bold", fontsize=10)
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    for bar, tp, tm in zip(b_m, m_tp, m_time):
        ax1.text(bar.get_x() + bar.get_width()/2, tp + 0.5, f"{tp:.1f} MB/s\n({tm})",
                 ha="center", va="bottom", fontsize=8.3, fontweight="bold")
    ax1.set_ylim(top=24.0)

    # Panel 2: Real 2-machine QUIC setup time (1-RTT 100ms vs 0-RTT 100ms vs Offline LAN)
    s_labels = ["QUIC 1-RTT\n(WAN delay 100ms)", "QUIC 0-RTT\n(WAN delay 100ms)", "Offline LAN\n(--local auto-quic)"]
    s_ms = [417, 307, 55]
    s_notes = ["417 ms", "307 ms\n(-110 ms ≈ 1 RTT)", "55 ms\n(0% loss)"]
    s_colors = ["#1f77b4", "#2ca02c", "#17becf"]
    b_s = ax2.bar(s_labels, s_ms, color=s_colors, width=0.52)
    ax2.set_ylabel("Thời gian mở kênh QUIC trên 2 máy thật (ms)")
    ax2.set_title("Hiệu quả 0-RTT & Offline LAN trên 2 laptop thật", fontweight="bold", fontsize=10)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    for bar, ms, note in zip(b_s, s_ms, s_notes):
        ax2.text(bar.get_x() + bar.get_width()/2, ms + 12, note,
                 ha="center", va="bottom", fontsize=8.3, fontweight="bold")
    ax2.set_ylim(top=510)

    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "chart4_two_machine_real.png")
    plt.close()


def set_cell_bg(cell, hex_color):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), hex_color)
    tcPr.append(shd)


def set_cell_margins(cell, top=80, bottom=80, left=120, right=120):
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for m, val in [("top", top), ("bottom", bottom), ("left", left), ("right", right)]:
        node = OxmlElement(f"w:{m}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def add_table(doc, headers, rows, col_widths=None):
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    hdr_cells = table.rows[0].cells
    for i, h in enumerate(headers):
        hdr_cells[i].text = ""
        hdr_cells[i].vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        p = hdr_cells[i].paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(2)
        p.paragraph_format.space_after = Pt(2)
        r = p.add_run(h)
        r.bold = True
        r.font.name = "Times New Roman"
        r.font.size = Pt(10)
        r.font.color.rgb = RGBColor(255, 255, 255)
        set_cell_bg(hdr_cells[i], "1F4E79")
        set_cell_margins(hdr_cells[i])
        if col_widths and i < len(col_widths):
            hdr_cells[i].width = Inches(col_widths[i])

    for r_idx, row in enumerate(rows):
        cells = table.rows[r_idx + 1].cells
        bg = "F2F6FA" if r_idx % 2 == 1 else "FFFFFF"
        for c_idx, val in enumerate(row):
            cells[c_idx].text = ""
            cells[c_idx].vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            p = cells[c_idx].paragraphs[0]
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(2)
            run = p.add_run(str(val))
            run.font.name = "Times New Roman"
            run.font.size = Pt(10)
            set_cell_bg(cells[c_idx], bg)
            set_cell_margins(cells[c_idx])
            if col_widths and c_idx < len(col_widths):
                cells[c_idx].width = Inches(col_widths[c_idx])

    p_sp = doc.add_paragraph()
    p_sp.paragraph_format.space_before = Pt(0)
    p_sp.paragraph_format.space_after = Pt(4)


def add_code_block(doc, lines):
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = tbl.rows[0].cells[0]
    set_cell_bg(cell, "F5F7FA")
    set_cell_margins(cell, top=100, bottom=100, left=160, right=160)
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    p.paragraph_format.line_spacing = 1.15
    run = p.add_run("\n".join(lines))
    run.font.name = "Consolas"
    run.font.size = Pt(9.2)
    run.font.color.rgb = RGBColor(20, 40, 70)
    p_sp = doc.add_paragraph()
    p_sp.paragraph_format.space_before = Pt(0)
    p_sp.paragraph_format.space_after = Pt(4)


def add_callout(doc, title, text, bg="EBF3FA"):
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = tbl.rows[0].cells[0]
    set_cell_bg(cell, bg)
    set_cell_margins(cell, top=100, bottom=100, left=160, right=160)
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    r1 = p.add_run(title + ": ")
    r1.bold = True
    r1.font.name = "Times New Roman"
    r1.font.size = Pt(11)
    r1.font.color.rgb = RGBColor(31, 78, 121)
    r2 = p.add_run(text)
    r2.font.name = "Times New Roman"
    r2.font.size = Pt(11)
    p_sp = doc.add_paragraph()
    p_sp.paragraph_format.space_before = Pt(0)
    p_sp.paragraph_format.space_after = Pt(4)


def add_heading_styled(doc, text, level=1):
    h = doc.add_heading(text, level=level)
    for run in h.runs:
        run.font.name = "Times New Roman"
        if level == 1:
            run.font.color.rgb = RGBColor(31, 78, 121)
            run.font.size = Pt(14)
        elif level == 2:
            run.font.color.rgb = RGBColor(46, 117, 182)
            run.font.size = Pt(12.5)
    return h


def add_bullet(doc, bold_prefix, text):
    p = doc.add_paragraph(style="List Bullet")
    p.paragraph_format.space_after = Pt(3)
    r1 = p.add_run(bold_prefix)
    r1.bold = True
    r1.font.name = "Times New Roman"
    r2 = p.add_run(text)
    r2.font.name = "Times New Roman"
    return p


def add_figure(doc, path: Path, caption: str, width_in: float = 6.1):
    if not path.exists():
        return
    p_img = doc.add_paragraph()
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_img.paragraph_format.space_before = Pt(4)
    p_img.paragraph_format.space_after = Pt(2)
    p_img.add_run().add_picture(str(path), width=Inches(width_in))
    p_cap = doc.add_paragraph()
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_cap.paragraph_format.space_after = Pt(8)
    rc = p_cap.add_run(caption)
    rc.italic = True
    rc.font.name = "Times New Roman"
    rc.font.size = Pt(10.5)


def add_cover_page(doc):
    for line, size, bold, color, after in [
        ("KHOA CÔNG NGHỆ THÔNG TIN", 13, True, (31, 78, 121), 2),
        ("BỘ MÔN MẠNG & TRUYỀN THÔNG MÁY TÍNH", 12, True, (60, 60, 60), 36),
        ("BÁO CÁO BÀI TẬP LỚN", 18, True, (31, 78, 121), 6),
        ("HỌC PHẦN: LẬP TRÌNH MẠNG (NETWORK PROGRAMMING)", 13, True, (46, 117, 182), 28),
    ]:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(after)
        r = p.add_run(line)
        r.bold = bold
        r.font.name = "Times New Roman"
        r.font.size = Pt(size)
        r.font.color.rgb = RGBColor(*color)

    # Box đề tài
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = tbl.rows[0].cells[0]
    set_cell_bg(cell, "F2F6FA")
    set_cell_margins(cell, top=180, bottom=180, left=220, right=220)
    p_t = cell.paragraphs[0]
    p_t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_lbl = p_t.add_run("ĐỀ TÀI:\n")
    r_lbl.bold = True
    r_lbl.font.name = "Times New Roman"
    r_lbl.font.size = Pt(12)
    r_lbl.font.color.rgb = RGBColor(80, 80, 80)

    r_title = p_t.add_run(
        "TÍCH HỢP VÀ TỐI ƯU HÓA TẦNG GIAO VẬN QUIC (RFC 9000),\n"
        "STUN/UDP HOLE PUNCHING VÀ HOT CONNECTION MIGRATION\n"
        "TRÊN CÔNG CỤ TRUYỀN TỆP P2P CROC (v11.6.7)"
    )
    r_title.bold = True
    r_title.font.name = "Times New Roman"
    r_title.font.size = Pt(14.5)
    r_title.font.color.rgb = RGBColor(31, 78, 121)

    p_sp = doc.add_paragraph()
    p_sp.paragraph_format.space_before = Pt(36)

    add_table(
        doc,
        ["Thông tin nhóm thực hiện", "Chi tiết"],
        [
            ["Sinh viên thực hiện", "[Điền Họ tên SV1 — MSSV1] / [Điền Họ tên SV2 — MSSV2]"],
            ["Lớp học phần", "[Điền mã lớp — Học kỳ]"],
            ["Giảng viên hướng dẫn", "[Điền Họ tên Giảng viên]"],
            ["Nền tảng mã nguồn", "schollz/croc v11.6.7 (Go + quic-go v0.66.0 + PAKE p256)"],
            ["Phạm vi đóng góp", "Tầng giao vận --transport quic & auto-quic, Dual-Stack IPv4/IPv6, 2×STUN Symmetric NAT, QUIC Control Stream, Hot & Auto Migration, 0-RTT & Zero-Spin WAN Simulator"],
        ],
        col_widths=[2.2, 4.3],
    )

    p_ft = doc.add_paragraph()
    p_ft.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_ft.paragraph_format.space_before = Pt(48)
    rf = p_ft.add_run("Hà Nội, tháng 12 năm 2026")
    rf.italic = True
    rf.font.name = "Times New Roman"
    rf.font.size = Pt(11.5)

    doc.add_page_break()


def main():
    seq_img = generate_sequence_diagram()
    regenerate_vietnamese_charts()

    doc = Document()
    for section in doc.sections:
        section.top_margin = Cm(2.2)
        section.bottom_margin = Cm(2.2)
        section.left_margin = Cm(2.5)
        section.right_margin = Cm(2.0)

    style = doc.styles["Normal"]
    style.font.name = "Times New Roman"
    style.font.size = Pt(12)
    style.paragraph_format.line_spacing = 1.25
    style.paragraph_format.space_after = Pt(5)

    # Trang bìa
    add_cover_page(doc)

    # =========================================================================
    # CHƯƠNG 1
    # =========================================================================
    add_heading_styled(doc, "CHƯƠNG 1. ĐẶT VẤN ĐỀ VÀ PHÂN TÍCH HIỆN TRẠNG CROC v11.6.7", level=1)

    add_heading_styled(doc, "1.1. Tổng quan công cụ croc nguyên bản", level=2)
    doc.add_paragraph(
        "croc (github.com/schollz/croc, phiên bản nền tảng nghiên cứu v11.6.7) là công cụ dòng lệnh truyền tệp ngang hàng (P2P) "
        "viết bằng Go, nổi bật nhờ khả năng xác thực bằng cụm mã ngắn dễ nhớ qua giao thức PAKE (Password-Authenticated Key Exchange, "
        "đường cong p256), mã hóa đầu-cuối AES-GCM, nén dữ liệu, hỗ trợ truyền nhiều tệp/thư mục, khôi phục tải dở (Cold Resume bằng xxHash) "
        "và tự kết nối lại (ReconnectVersion = 1)."
    )
    doc.add_paragraph(
        "Tuy nhiên, khi phân tích sâu tầng giao vận dữ liệu (Data Plane) trong mã nguồn croc v11.6.7, hệ thống nguyên bản chỉ hỗ trợ "
        "3 chế độ --transport là relay, derp và auto (mặc định dùng TCP relay cho dữ liệu < 128 MB và chuyển sang Tailcat/DERP cho dữ liệu >= 128 MB). "
        "Từ phân tích mã nguồn và thử nghiệm, nhóm xác định 4 hạn chế kỹ thuật rõ rệt ở tầng vận chuyển:"
    )
    add_bullet(doc, "1) Nút thắt Data Relay TCP (--transport relay): ",
               "Mở 1 kênh điều khiển (9009) và 4 kết nối TCP dữ liệu rời rạc (9010–9013) đi vòng qua máy chủ Relay. Toàn bộ dung lượng tệp "
               "phải đi qua máy chủ trung gian, làm tăng gấp đôi độ trễ RTT, nghẽn băng thông Relay và tốn tài nguyên hạ tầng.")
    add_bullet(doc, "2) Chồng lớp nặng & lệ thuộc hạ tầng ngoài (--transport derp / Tailcat): ",
               "Để truyền trực tiếp ở file >= 128 MB, croc nhúng ngăn xếp App -> gVisor TCP (user-space) -> WireGuard -> UDP/DERP, "
               "phụ thuộc bản đồ máy chủ công cộng tailcat.dev/derpmap.json và cấm sử dụng trong chế độ nội mạng --local.")
    add_bullet(doc, "3) Mất kết nối phải chạy lại PAKE khi đổi đường truyền (ReconnectVersion = 1): ",
               "Vì TCP định danh phiên bằng 4-tuple (IP nguồn, Port nguồn, IP đích, Port đích), khi thiết bị chuyển mạng (Wi-Fi <-> 4G) hoặc "
               "NAT đổi ánh xạ cổng, croc phải gọi resetForReconnectAttempt(): đóng toàn bộ socket, xóa khóa phiên c.Key và quay lại Relay chạy lại PAKE từ đầu.")
    add_bullet(doc, "4) Không hỗ trợ 0-RTT trên mạng WAN độ trễ cao: ",
               "Mỗi lần kết nối lại hoặc gửi lặp cùng mã phiên trên mạng RTT 50–200 ms đều phải tốn lại đủ vòng bắt tay kết nối.")

    add_heading_styled(doc, "1.2. So sánh croc nguyên bản và phiên bản cải tiến (--transport quic / auto-quic)", level=2)
    add_table(
        doc,
        ["Tiêu chí kỹ thuật", "croc v11.6.7 nguyên bản", "Bản cải tiến (--transport quic / auto-quic)"],
        [
            ["Tầng giao vận dữ liệu & điều khiển",
             "4–8 socket TCP qua Relay (hoặc gVisor TCP -> WireGuard -> DERP); kênh điều khiển luôn chạy TCP.",
             "1 socket UDP Dual-Stack (buffer 8 MB) ghép kênh N QUIC data streams (mặc định 4, tùy chỉnh 1..16) + 1 QUIC Control Stream riêng [0x43, 0]."],
            ["Xuyên NAT & Truyền P2P",
             "Phụ thuộc Tailscale DERP (tailcat.dev); cấm dùng --transport derp với --local.",
             "Tự cài đặt STUN (RFC 5389 IPv4 & IPv6) + đối chiếu 2 server STUN phát hiện Symmetric NAT + UDP Hole Punching 2 chiều; chạy offline --local."],
            ["Đổi mạng / socket giữa chừng",
             "TCP đứt kết nối; ReconnectVersion=1 đóng socket, xóa c.Key, chạy lại PAKE.",
             "Hot & Auto Connection Migration (AddPath -> Probe -> Switch) trên phiên sống, 0 re-PAKE, không đứt luồng."],
            ["Kết nối lại cùng --code",
             "Bắt tay đầy đủ mỗi lần chạy.",
             "QUIC 0-RTT Resumption (persistentSessionCache mã hóa AES-256-GCM ghi nguyên tử + TTL 7 ngày), tiết kiệm ~1 RTT trên WAN."],
            ["Dự phòng khi bị chặn UDP / Symmetric NAT",
             "Không có chế độ QUIC thích ứng.",
             "Chế độ --transport auto-quic (và --quic-fallback) tự siết deadline xuống 1.5s–2s khi gặp Symmetric NAT và fallback 0ms với peer gốc không hỗ trợ QUIC."],
            ["Tương thích tính năng gốc",
             "PAKE, E2E AES-GCM, nén, thư mục, Cold Resume xxHash.",
             "Giữ nguyên 100% chế độ mặc định (--transport auto/relay/derp) và tương thích hoàn toàn nhờ adapter streamConn bọc *quic.Stream thành net.Conn."],
        ],
        col_widths=[1.5, 2.5, 2.5],
    )

    add_heading_styled(doc, "1.3. Đối chiếu các dự án mã nguồn mở QUIC P2P trên GitHub", level=2)
    doc.add_paragraph(
        "Trước khi thiết kế, nhóm đối chiếu 5 dự án truyền tệp P2P dùng QUIC tiêu biểu trên GitHub để chọn lọc kỹ thuật thực chiến "
        "và tích hợp gọn vào giao diện tailcatDataTransport có sẵn của croc v11.6.7:"
    )
    add_table(
        doc,
        ["Dự án tham khảo", "Kỹ thuật đặc trưng", "Cách nhóm kế thừa vào croc-upstream"],
        [
            ["maxomatic458/quic-send", "STUN tìm IP:Port public + UDP Hole Punching trực tiếp.", "Tự cài đặt RFC 5389 STUN (stun.go) không phụ thuộc thư viện ngoài."],
            ["dennis-tra/pcp (libp2p)", "DCUtR: mượn kênh Relay sẵn có để phối hợp đục lỗ 2 chiều.", "Tận dụng TypeTailcatOffer & TypeTailcatStatus ('ready|<token>') ký HMAC qua PAKE."],
            ["n0-computer/sendme (Iroh)", "Đa stream QUIC + fallback qua Relay + migration.", "4 stream QUIC trên 1 socket UDP + Hot Migration + cờ --quic-fallback."],
            ["samsungplay/Thruflux", "Cấu hình cửa sổ BDP lớn cho truyền tệp dung lượng cao.", "Stream window 16–64 MB, connection window 256 MB, UDP buffer 8 MB."],
            ["ShiinaSaku/Hayate", "Hỗ trợ truyền QUIC nội mạng LAN không cần Internet.", "Mở khóa --local --transport quic (tắt STUN); giữ AES-GCM của croc để bảo toàn tương thích."],
        ],
        col_widths=[1.6, 2.3, 2.6],
    )

    # =========================================================================
    # CHƯƠNG 2
    # =========================================================================
    add_heading_styled(doc, "CHƯƠNG 2. THIẾT KẾ KIẾN TRÚC VÀ CÁC CẢI TIẾN KỸ THUẬT CỐT LÕI", level=1)

    add_heading_styled(doc, "2.1. Bản đồ mã nguồn và chiến lược tích hợp sạch", level=2)
    doc.add_paragraph(
        "Thay vì viết tách rời một ứng dụng đơn giản thiếu các tính năng thực tế, nhóm tích hợp trực tiếp vào mã nguồn gốc "
        "croc v11.6.7 theo mô hình mở rộng sạch: chỉ sửa tối thiểu các điểm nối ở src/cli và src/croc, còn toàn bộ tầng vận chuyển "
        "QUIC được đóng gói độc lập trong package mới src/quictransport/."
    )
    add_table(
        doc,
        ["Tệp / Module", "Vai trò trong hệ thống", "Các hàm / thành phần trọng tâm"],
        [
            ["src/cli/cli.go\nsrc/croc/croc.go\nsrc/croc/client_state.go",
             "Giao diện dòng lệnh & cấu hình phiên",
             "Thêm --transport quic & auto-quic, --quic-fallback, --quic-streams (1..16), --quic-no-0rtt, --quic-no-auto-migrate, --quic-sim-loss/burst-loss/delay/jitter/rate, --quic-migrate-after; mở khóa --local; pre-prepare & tách kênh điều khiển sang QUIC."],
            ["src/croc/tailcat_negotiation.go\nsrc/croc/tailcat_data_transport.go",
             "Đàm phán giao vận & chuyển đổi control",
             "compositeDataTransport, quicPreparingDialTransport, trao đổi CROC-QUIC-1: offer & ready| punch status (có cờ SymmetricNAT), siết fallback 1.5s–2s, fallback 0ms với peer gốc, gắn QUIC Control Stream."],
            ["src/quictransport/transport.go",
             "Lõi giao vận QUIC (RFC 9000)",
             "listenUDPAuto() (Dual-Stack IPv4/IPv6), PrepareSocket(), ListenPrepared(), PunchPeers() (hủy theo context), PrepareDialWithSocket(), Dial(), Accept() (deadline chống slowloris), Bundle.Migrate(), pathMonitorLoop()."],
            ["src/quictransport/stun.go",
             "Khám phá NAT & Symmetric NAT (RFC 5389)",
             "DiscoverPublicAddrInfo() đối chiếu 2 server STUN với DNS song song, parseSTUNBindingResponse() giải mã XOR-MAPPED-ADDRESS cả IPv4 (0x01) và IPv6 (0x02)."],
            ["src/quictransport/session_cache.go\nstream_conn.go, lossy_conn.go\ntimer_res_*.go",
             "0-RTT, Adapter net.Conn & WAN Simulator",
             "persistentSessionCache (AES-256-GCM ghi nguyên tử + TTL 7 ngày), streamConn bọc *quic.Stream, LossyPacketConn dùng min-heap zero-spin + winmm.dll timeBeginPeriod(1) + Gilbert-Elliott burst loss & rate shaping."],
        ],
        col_widths=[1.8, 1.7, 3.0],
    )

    add_figure(doc, seq_img, "Hình 2.1: Sơ đồ tuần tự hoạt động của croc --transport auto-quic / quic (Dual-Stack, 2×STUN, 0-RTT & Hot Migration).", width_in=6.3)

    add_heading_styled(doc, "2.2. Các cải tiến cốt lõi và tối ưu hiệu năng thiết lập", level=2)
    add_bullet(doc, "Cải tiến 1 — QUIC Native Multiplexing, Control Stream & streamConn Adapter: ",
               "Một kết nối *quic.Conn trên 1 socket UDP Dual-Stack (buffer 8 MB) mở N luồng dữ liệu hai chiều (mặc định 4, tùy chỉnh 1..16 qua --quic-streams) "
               "với tiền tố [0x51, idx] và 1 luồng điều khiển riêng [0x43, 0]. Sau khi chốt TypeTransportSelect('quic'), kênh điều khiển c.conn[0] được chuyển sang "
               "QUIC Control Stream (tách khỏi socket TCP :9009) kèm cơ chế graceful drain trước khi gửi CONNECTION_CLOSE, đồng thời toàn bộ luồng dữ liệu bọc qua streamConn thành net.Conn chuẩn.")
    add_bullet(doc, "Cải tiến 2 — Tự cài đặt STUN (RFC 5389 IPv4/IPv6), Phát hiện Symmetric NAT & UDP Hole Punching: ",
               "Cả hai đầu gửi STUN Binding Request 20 byte tới đồng thời stun.l.google.com:19302 và stun.cloudflare.com:3478 (phân giải DNS song song theo context). "
               "Bộ phân tích giải mã XOR-MAPPED-ADDRESS cho cả IPv4 (0x01) lẫn IPv6 (0x02) và đối chiếu 2 phản hồi để phát hiện sớm Symmetric NAT (khác port theo đích). "
               "Sau khi trao đổi danh sách endpoint (LAN v4, IPv6 toàn cầu, STUN public) đã ký HMAC qua PAKE, Sender chạy PunchPeers() bắn gói mở bảng NAT song song với Receiver chạy Dial().")
    add_bullet(doc, "Cải tiến 3 — Tối ưu Overlapped Pre-Preparation & Chống treo Dial-Race: ",
               "Thay vì gọi STUN tuần tự ở hai đầu (tốn 261 ms ở bản sơ khai), hệ thống chạy nền PrepareSocket() ở Sender ngay khi gọi Send() và ở Receiver ngay khi nhận TypePAKE; "
               "collectCandidateAddrs() ưu tiên IP LAN chính và IPv6 toàn cầu trước card ảo/loopback; Dial() trả về ngay khi candidate đầu tiên thắng; "
               "Listener.Accept() chạy acceptStreams() đồng thời theo từng goroutine có deadline 5 giây chống chiếm dụng kết nối (slowloris).")
    add_bullet(doc, "Cải tiến 4 — Hot & Auto Connection Migration không chạy lại PAKE: ",
               "Bundle.Migrate() mở UDP socket mới, gọi conn.AddPath(newTr) -> path.Probe(ctx) (trao đổi PATH_CHALLENGE/PATH_RESPONSE theo RFC 9000) -> path.Switch(), "
               "đồng thời thu hồi an toàn các secondary path cũ sau cửa sổ drain 2 giây mà không làm hỏng transport chính sở hữu *quic.Conn. "
               "Vòng lặp pathMonitorLoop() theo dõi bảng định tuyến tới peer mỗi 500 ms để tự kích hoạt migration và thử lại khi giao diện mạng khôi phục.")
    add_bullet(doc, "Cải tiến 5 — Chế độ thích ứng --transport auto-quic & Tương thích ngược 0 ms: ",
               "Chế độ mới --transport auto-quic tự động ưu tiên P2P QUIC (deadline mặc định 2 giây), tự siết xuống 1.5 giây nếu phát hiện Symmetric NAT ở bất kỳ đầu nào, "
               "và fallback tức thời (0 ms) sang TCP Relay nếu kết nối tới máy chạy croc nguyên bản không có năng lực quicFeature.")

    add_heading_styled(doc, "2.3. Mô hình bảo mật không cần CA, 0-RTT & Chống Replay Attack", level=2)
    add_bullet(doc, "TLS 1.3 Certificate Pinning kết hợp PAKE: ",
               "Sender tự sinh chứng chỉ TLS 1.3 tạm thời (ECDSA P-256) trong RAM và tính mã băm SHA-256 (CertSHA256). "
               "Toàn bộ trường của gói chào CROC-QUIC-1: (endpoint, CertSHA256, số stream, tham số mô phỏng, cờ No0RTT, SymmetricNAT) đều được ký HMAC-SHA256 bằng khóa PAKE c.Key. "
               "Receiver xác thực MAC bằng subtle.ConstantTimeCompare trước khi dial và ghim cứng CertSHA256 trong tls.Config.VerifyConnection.")
    add_bullet(doc, "QUIC 0-RTT Resumption bền vững, ghi nguyên tử & Chống Replay Attack (RFC 9001): ",
               "persistentSessionCache lưu TLS 1.3 Session Ticket xuống đĩa có mã hóa AES-256-GCM (khóa dẫn xuất từ SharedSecret), ghi nguyên tử (CreateTemp + Rename) và tự dọn tệp quá hạn TTL 7 ngày. "
               "Có thể tắt tường minh qua --quic-no-0rtt (đồng bộ sang cả Receiver). Về rủi ro Replay Attack (RFC 9001), "
               "mọi khung dữ liệu ứng dụng bên trong của croc đều mã hóa bằng khóa PAKE c.Key sinh mới mỗi phiên nên gói phát lại từ phiên cũ lập tức bị từ chối.")
    add_bullet(doc, "Bền vững trước mạng hạn chế (--transport auto-quic / --quic-fallback): ",
               "Khi gặp Double Symmetric NAT hoặc tường lửa chặn UDP, Sender tự phát hiện qua cờ SymmetricNAT/timeout và gửi TypeTransportSelect('relay') để hạ mượt về TCP Relay mà không treo người dùng.")

    # =========================================================================
    # CHƯƠNG 3
    # =========================================================================
    add_heading_styled(doc, "CHƯƠNG 3. PHƯƠNG PHÁP ĐO, KẾT QUẢ THỰC NGHIỆM VÀ ĐÁNH GIÁ", level=1)

    add_heading_styled(doc, "3.1. Công cụ mô phỏng WAN Zero-Spin & Kiểm thử tự động (47/47 PASS với -race)", level=2)
    doc.add_paragraph(
        "Để đánh giá có lặp lại mà không cần cài phần mềm ngoài hay quyền quản trị, nhóm xây dựng lớp bọc LossyPacketConn ở user-space "
        "với đầy đủ tham số WAN: --quic-sim-delay (RTT), --quic-sim-jitter (biến thiên trễ), --quic-sim-loss (mất gói đều), "
        "--quic-sim-burst-loss (mô hình chuỗi mất gói 2 trạng thái Gilbert-Elliott), --quic-sim-rate (giới hạn băng thông token-bucket) và --quic-migrate-after. "
        "So với bản sơ khai dùng busy-spin, phiên bản hoàn thiện thay thế bằng bộ lập lịch min-heap (container/heap) kết hợp nâng độ phân giải timer Windows qua winmm.dll timeBeginPeriod(1) "
        "(có bộ đếm tham chiếu), giúp đạt sai số trễ ~1 ms với 0% CPU spin và đảm bảo không drop kép (chỉ áp dụng xác suất mất gói tại WriteTo mỗi đầu)."
    )
    doc.add_paragraph(
        "Toàn bộ mã nguồn được kiểm chứng nghiêm ngặt với Go Race Detector (-race), đạt 47/47 bài kiểm thử PASS và 0 data race: "
        "(1) 18 unit/security/resilience test trong src/quictransport (Offer/Punch MAC tampering, MITM wrong cert pinning, 0-RTT & --quic-no-0rtt, "
        "atomic session cache & TTL pruning, slowloris stream deadline, 2-STUN Symmetric NAT mock, IPv6 XOR-MAPPED-ADDRESS, Dual-Stack [::1], "
        "Auto-Migration khi đổi IP & khôi phục sau rớt mạng, Gilbert-Elliott burst loss/jitter/rate shaping, và QUIC Control Stream); "
        "(2) 3 bộ test kiểm tra hợp lệ cờ CLI trong src/cli; "
        "(3) 26 integration/E2E test trong src/croc (truyền tệp QUIC/auto-quic, Cold Resume + 0-RTT, Offline --local, đa tệp + tệp 0-byte, "
        "tương thích peer gốc không QUIC, 1 & 8 streams, hố đen UDP thực tự fallback về Relay, mạng WAN nặng jitter+burst loss, cùng toàn bộ bộ kiểm thử Tailcat/Staged gốc). "
        "Kiểm tra hồi quy toàn bộ gói lõi nguyên bản (comm, crypt, message, tcp) đạt 100% PASS và biên dịch chéo sang Linux amd64 thành công không lỗi."
    )

    add_heading_styled(doc, "3.2. Thực nghiệm 1: So sánh các chế độ truyền trên cùng máy Windows (20 MB, N = 10)", level=2)
    doc.add_paragraph(
        "Quy ước đo: mỗi cấu hình chạy lặp N = 10 lần trên Windows 11 với tệp ngẫu nhiên 20 MB (entropy cao từ os.urandom), "
        "cô lập tiến trình Relay riêng cho từng nhóm, tính thời gian từ lúc khởi chạy Receiver (loại bỏ sai số sleep khởi động Sender), "
        "đối chiếu toàn vẹn SHA-256 mọi lượt, báo cáo cả giá trị Trung vị (Median) và phân vị P95."
    )

    cfgs = RESULTS["configs"]
    rows_20m = []
    labels_map = [
        ("relay_20m", "--transport relay (TCP, 4 cổng)"),
        ("auto_20m", "--transport auto (20 MB -> chọn Relay)"),
        ("local_tcp_20m", "--local mặc định (TCP nội mạng)"),
        ("local_quic_20m", "--local --transport quic (offline, không STUN)"),
        ("quic_1rtt_20m", "--transport quic (1-RTT + Overlapped STUN)"),
        ("quic_0rtt_20m", "--transport quic (0-RTT + Overlapped STUN)"),
        ("derp_20m", "--transport derp (cùng máy sau NAT local)"),
    ]
    for k, label in labels_map:
        c = cfgs[k]
        succ = f"{c['success']}/{c['n']}"
        if c["success"] == 0:
            succ += " (timeout)"
        elif "zero_rtt_hits" in c:
            succ += f" (0-RTT {c['zero_rtt_hits']}/{c['n']})"
        setup_str = f"{c['setup_median_ms']} / {c['setup_p95_ms']} ms" if "setup_median_ms" in c else "Timeout"
        tp_str = f"{c['tp_median_MBps']} / {c['tp_p95_low_MBps']} MB/s" if "tp_median_MBps" in c else "N/A"
        rows_20m.append([label, succ, f"{c['wall_median_s']} / {c['wall_p95_s']} s", setup_str, tp_str])

    add_table(
        doc,
        ["Cấu hình (File 20 MB, N = 10)", "Thành công", "Tổng thời gian (Med / P95)", "PAKE -> Transport (Med / P95)", "Thông lượng đầu-cuối (Med / P95)"],
        rows_20m,
        col_widths=[2.0, 1.05, 1.15, 1.15, 1.15],
    )

    add_table(
        doc,
        ["Hạng mục đối chiếu cải thiện nội bộ", "Trước tối ưu", "Sau tối ưu (Prebind + Concurrent Accept)", "Mức cải thiện"],
        [
            ["PAKE -> Transport (QUIC 1-RTT + STUN)", "261.05 ms", f"{cfgs['quic_1rtt_20m']['setup_median_ms']} ms (riêng QUIC+4 streams: {cfgs['quic_1rtt_20m']['quic_open_median_ms']} ms)", "Nhanh hơn 2.1x (10/10 OK)"],
            ["PAKE -> Transport & Tốc độ (QUIC 0-RTT)", "278.19 ms / 14.81 MB/s", f"{cfgs['quic_0rtt_20m']['setup_median_ms']} ms / {cfgs['quic_0rtt_20m']['tp_median_MBps']} MB/s", "Setup nhanh hơn 2.3x; 0-RTT thắng 1-RTT"],
            ["PAKE -> Transport (--local QUIC)", "157.12 ms", f"{cfgs['local_quic_20m']['setup_median_ms']} ms (riêng QUIC+4 streams: {cfgs['local_quic_20m']['quic_open_median_ms']} ms)", "Nhanh hơn 2.0x"],
            ["WAN 20 ms / 2% loss + Hot Migration", "7/10 OK (4.919 s)", f"{RESULTS['wan_2m'][-1]['success']}/10 OK ({RESULTS['wan_2m'][-1]['wall_median_s']} s, 10/10 migrated)", "Độ tin cậy 100%, nhanh hơn 1.7x"],
        ],
        col_widths=[2.0, 1.3, 1.9, 1.3],
    )

    add_figure(doc, CHARTS_DIR / "chart1_setup_comparison.png",
               "Hình 3.1: Thời gian thiết lập từ peer-pake-complete tới transport-ready sau tối ưu Overlapped Prebind (N = 10).")
    add_figure(doc, CHARTS_DIR / "chart2_throughput_modes.png",
               "Hình 3.2: Thông lượng đầu-cuối tệp 20 MB trên cùng máy Windows (GSO = false trên loopback).")

    add_heading_styled(doc, "3.3. Thực nghiệm 2: Chứng minh định lượng QUIC 0-RTT theo độ trễ WAN (0–200 ms)", level=2)
    doc.add_paragraph(
        "Để loại bỏ biến thiên độ trễ mạng Internet từ máy chủ STUN công cộng và đo thuần túy hiệu quả của QUIC 0-RTT, "
        "nhóm chạy thực nghiệm trên tệp 512 KB ở chế độ --local --transport quic kết hợp giả lập RTT tăng dần (0, 50, 100, 200 ms, N = 5 mỗi mức):"
    )
    rtt_rows = []
    for r in RESULTS.get("rtt_0rtt_512k", []):
        saved_open = round(r["one_rtt_open_ms"] - r["zero_rtt_open_ms"], 1)
        saved_setup = round(r["one_rtt_setup_ms"] - r["zero_rtt_setup_ms"], 1)
        rtt_rows.append([
            f"{r['rtt_ms']} ms",
            f"{r['one_rtt_open_ms']} ms",
            f"{r['zero_rtt_open_ms']} ms",
            f"-{saved_open} ms",
            f"{r['one_rtt_setup_ms']} -> {r['zero_rtt_setup_ms']} ms (-{saved_setup} ms)",
            f"{r['zero_rtt_hits']}/{r['n']}",
        ])
    add_table(
        doc,
        ["WAN RTT mô phỏng", "QUIC 1-RTT (Mở 4 streams)", "QUIC 0-RTT (Mở 4 streams)", "Giảm trễ QUIC", "PAKE -> Transport (1-RTT -> 0-RTT)", "0-RTT Hits"],
        rtt_rows,
        col_widths=[0.95, 1.05, 1.05, 0.85, 1.85, 0.75],
    )
    add_figure(doc, CHARTS_DIR / "chart3_0rtt_vs_1rtt_rtt.png",
               "Hình 3.3: Hiệu quả giảm đúng ~1 RTT của QUIC 0-RTT Resumption theo độ trễ mạng WAN (0–200 ms, N = 5).")

    add_heading_styled(doc, "3.4. Thực nghiệm 3: Khả năng chịu lỗi WAN và Hot Connection Migration (2 MB, N = 10)", level=2)
    wan_rows = []
    for w in RESULTS["wan_2m"]:
        wan_rows.append([
            w["label"],
            f"{w['success']}/{w['n']}",
            f"{w['wall_median_s']} / {w['wall_p95_s']} s",
            f"{w['setup_median_ms']} ms",
            f"{w['tp_median_MBps']} MB/s",
            f"{w['migrated_hits']}/{w['n']}",
        ])
    add_table(
        doc,
        ["Kịch bản mô phỏng WAN (2 MB, N = 10)", "Thành công", "Thời gian (Med / P95)", "Setup Med", "Thông lượng Med", "Migrated"],
        wan_rows,
        col_widths=[1.8, 0.85, 1.2, 0.85, 1.0, 0.8],
    )
    add_figure(doc, CHARTS_DIR / "chart3_wan_loss_migration.png",
               "Hình 3.4: Thời gian truyền và tỉ lệ hoàn tất 10/10 của QUIC dưới RTT, mất gói một chiều và Hot Migration (N = 10).")

    add_heading_styled(doc, "3.5. Thực nghiệm thực địa trên 2 máy tính Windows thật (LAN, WAN, IPv6 & File 2.0 GB)", level=2)
    doc.add_paragraph(
        "Bên cạnh bộ đo lặp trên cùng máy, nhóm triển khai thử nghiệm thực tế trên 2 laptop Windows 11 độc lập "
        "(Máy gửi: 192.168.1.240, IP công cộng 183.80.156.167, IPv6 2405:4802:17e1:75d0::/64; Máy nhận: 192.168.1.14) "
        "qua máy chủ signaling công cộng mặc định của croc (1.getcroc.com / 2.getcroc.com / 4.getcroc.com), mạng offline LAN và kịch bản 2 nhà mạng khác nhau:"
    )
    add_table(
        doc,
        ["Kịch bản thực địa 2 máy thật", "Cấu hình / Tệp", "Kết quả đo thực tế", "Nhận xét kỹ thuật"],
        [
            ["1. So sánh trực diện TCP Relay vs QUIC P2P (--no-local)",
             "test_50MB.bin (50 MB)\nCùng Wi-Fi 5 GHz",
             "croc gốc (TCP Relay): 4.3 MB/s (12s)\nauto-quic P2P: 19.0 MB/s (2s)",
             "QUIC P2P nhanh gấp 4.4 lần vì bỏ qua vòng cổ chai relay công cộng ở nước ngoài (rtt_min = 2.86 ms, setup 235 ms)."],
            ["2. QUIC 0-RTT & Dual-Stack IPv6 trên 2 máy thật",
             "README.md (--quic-sim-delay 100ms)",
             "Lần 1 (1-RTT): setup 417 ms\nLần 2 (0-RTT): setup 307 ms (-110 ms)",
             "Tiết kiệm trọn 1 RTT ngoài thực tế; đồng thời log ghi nhận kết nối thành công qua IPv6 toàn cầu [2405:4802:17e1:75d0:...]."],
            ["3. Chịu lỗi WAN khắc nghiệt + Hot Migration (2 máy)",
             "test_50MB.bin (20ms delay, 5ms jitter, 2% loss, 0.3 burst, migrate 2s)",
             "Hoàn tất 100%, pkts_sent = 38.305,\npkts_lost = 774 (2.02%), rtt_smooth = 24.15 ms",
             "Không ngắt phiên, không re-PAKE dưới mất gói theo cụm Gilbert-Elliott."],
            ["4A. Chế độ Offline LAN không cần Internet",
             "test_50MB.bin (--local --transport auto-quic)",
             "Setup 55 ms, tốc độ 19.0 MB/s (2s),\npkts_lost = 0",
             "Hoạt động 100% offline không cần tailcat.dev hay Internet (khắc phục giới hạn --local của Tailcat/DERP)."],
            ["4B. Khác nhà mạng thật (Double Symmetric NAT)",
             "test_50MB.bin (183.80.156.167 <-> 42.118.148.231)",
             "Cả 2 đầu báo symmetric_nat=true -> tự fallback sang 4.getcroc.com sau ~2s, 15 MB/s",
             "Phát hiện chính xác Symmetric NAT 2 đầu và hạ mượt về TCP Relay, hoàn tất 100% không treo."],
            ["5. Tải nặng tệp lớn 2.0 GB + Hot Migration",
             "test_2GB.bin (2.0 GiB, --transport auto-quic --quic-migrate-after 3s)",
             "47.23 s (43.36 MB/s), migrated=true,\npkts_lost = 0, SHA-256 khớp 100%",
             "Chứng minh ổn định bộ nhớ, đường ống chunk và Hot Migration trên dữ liệu lớn."],
        ],
        col_widths=[1.5, 1.5, 1.7, 1.8],
    )
    add_figure(doc, CHARTS_DIR / "chart4_two_machine_real.png",
               "Hình 3.5: Kết quả thực nghiệm thực địa trên 2 máy tính Windows thật — QUIC P2P nhanh gấp 4.4× so với croc TCP Relay và rút gọn 110 ms nhờ 0-RTT.", width_in=6.3)

    add_heading_styled(doc, "3.6. Phân tích trung thực giới hạn & Khi nào nên dùng QUIC thay TCP?", level=2)
    lt = cfgs["local_tcp_20m"]
    lq = cfgs["local_quic_20m"]
    add_callout(
        doc,
        "Đánh giá khoa học khách quan",
        f"Kết quả thực nghiệm chỉ rõ hai mặt rất nhất quán: (A) Trên 2 máy thật khi đi qua public relay (--no-local), "
        f"QUIC P2P đạt 19.0 MB/s nhanh gấp 4.4× so với croc TCP Relay gốc (4.3 MB/s) nhờ bỏ qua chặng trung chuyển xuyên lục địa; "
        f"(B) Ngược lại, trên cùng máy Windows (loopback / LAN sạch 0% mất gói), --local TCP ({lt['tp_median_MBps']} MB/s) vẫn nhanh hơn "
        f"--local QUIC ({lq['tp_median_MBps']} MB/s) vì TCP có Loopback Fast Path trong nhân OS còn Go UDP trên Windows có GSO=false "
        f"(mỗi gói ~1.2 KB tốn 1 syscall) và giữ mã hóa 2 lớp (AES-GCM của croc + TLS 1.3 của QUIC). "
        f"Ngoài ra, các tham số --quic-sim-* chỉ giả lập mạng xấu trong tầng UDP của quictransport (để đo so sánh trực diện TCP vs QUIC dưới cùng mức mất gói cần công cụ tầng HĐH như tc netem / clumsy), "
        f"và Hot Migration đổi thẳng từ Wi-Fi LAN sang 4G sau Double Symmetric NAT đòi hỏi có UDP Relay/MASQUE hoặc IPv6 mở firewall ở phía nhận."
    )
    add_table(
        doc,
        ["Ngữ cảnh mạng thực tế", "Chế độ khuyến nghị", "Lý do kỹ thuật"],
        [
            ["Truyền P2P qua Internet hoặc cùng Wi-Fi không nhớ IP máy kia",
             "--transport auto-quic",
             "Mặc định thử QUIC P2P trước (nhanh gấp ~4.4× qua public signaling), tự siết deadline 1.5s–2s về TCP Relay nếu gặp Symmetric NAT."],
            ["Mạng hay đổi đường truyền / NAT rebinding / cùng router đổi băng tần",
             "--transport auto-quic / quic",
             "Hot & Auto Connection Migration giữ sống kết nối qua Connection ID (AddPath -> Probe -> Switch), kèm QUIC Control Stream tách khỏi TCP."],
            ["Mạng WAN RTT cao (50–200 ms), mất gói 1–2%, gửi lặp / Resume",
             "--transport quic",
             "N stream độc lập chống HoL blocking, phục hồi mất gói RFC 9002 chính xác, 0-RTT rút ngắn đúng ~1 RTT."],
            ["Cần truyền trực tiếp nội mạng / tránh phụ thuộc Tailscale DERP",
             "--local --transport auto-quic",
             "Chạy hoàn toàn offline không cần Internet hay tailcat.dev (setup 55 ms, 0% mất gói), kiến trúc gọn hơn WireGuard + gVisor TCP."],
            ["Cùng máy Windows (loopback) hoặc file cực lớn nội mạng LAN siêu sạch",
             "--local (TCP mặc định)",
             "Nhân OS tối ưu TCP tốt hơn UDP user-space (GSO=false) và tránh chi phí mã hóa 2 lớp."],
            ["Mạng doanh nghiệp chặn sạch UDP / Double Symmetric NAT 2 nhà mạng",
             "--transport auto-quic (hoặc relay)",
             "2-STUN tự nhận diện symmetric_nat=true và hạ an toàn về TCP Relay sau 1.5s–2s, không treo."],
        ],
        col_widths=[2.1, 1.5, 2.9],
    )

    # =========================================================================
    # CHƯƠNG 4
    # =========================================================================
    add_heading_styled(doc, "CHƯƠNG 4. HƯỚNG DẪN TÁI LẬP, DEMO VÀ KẾT LUẬN", level=1)

    add_heading_styled(doc, "4.1. Lệnh biên dịch, kiểm thử và chạy demo trực tiếp", level=2)
    add_code_block(doc, [
        "cd croc-upstream",
        "go build -o croc-custom.exe .",
        "",
        "# 1. Chay tron bo 47 test tu dong voi Go Race Detector (0 data races):",
        "go test -race -v ./src/quictransport/...",
        "go test -race -v -run \"TestTransport|TestQUIC\" ./src/cli/...",
        "go test -race -v -run \"TestQUIC|TestTailcat|TestStaged\" ./src/croc/...",
        "",
        "# 2. Chay demo tu dong 5 kich ban (1-RTT, 0-RTT Resume, Offline --local, WAN Loss+Migration, auto-quic Jitter+Burst):",
        "powershell -ExecutionPolicy Bypass -File .\\scripts\\demo_quic.ps1 -SizeMB 5",
        "",
        "# 3. Demo so sanh truc dien tren 2 laptop that (khong can tu dung relay):",
        "#   croc goc (TCP Relay):  .\\croc-custom.exe send --no-local --transport relay --code cmp-tcp test_50MB.bin",
        "#   QUIC P2P (cai tien):   .\\croc-custom.exe --debug send --no-local --transport auto-quic --code cmp-quic test_50MB.bin",
        "#   May Nhan:              .\\croc-custom.exe --yes --overwrite --debug cmp-quic",
        "",
        "# 4. Demo thu cong 3 cua so Terminal (1 may, phong truong hop phong hoc mat Internet):",
        "#   Terminal 1 (Relay):    .\\croc-custom.exe relay --ports 29609,29610,29611,29612,29613",
        "#   Terminal 2 (Sender):   .\\croc-custom.exe --yes --relay 127.0.0.1:29609 --debug send --no-local --transport auto-quic --quic-sim-delay 20ms --quic-sim-jitter 5ms --quic-sim-loss 0.02 --quic-sim-burst-loss 0.3 --quic-migrate-after 150ms --code demo-lop demo.bin",
        "#   Terminal 3 (Receiver): .\\croc-custom.exe --yes --overwrite --relay 127.0.0.1:29609 --debug demo-lop",
    ])

    add_heading_styled(doc, "4.2. Kết luận và hướng phát triển", level=2)
    doc.add_paragraph(
        "Đề tài đã tích hợp thực chất, an toàn và hoàn chỉnh tầng giao vận QUIC (RFC 9000) cùng chế độ thích ứng --transport auto-quic "
        "vào mã nguồn mở croc v11.6.7 mà vẫn giữ nguyên 100% tính tương thích với bản gốc (47/47 bài kiểm thử tự động đạt PASS dưới -race, "
        "các gói lõi upstream không bị hồi quy và biên dịch chéo sang Linux thành công). Các đóng góp kỹ thuật trọng tâm gồm: "
        "QUIC đa luồng tùy chỉnh (1..16 streams) kèm QUIC Control Stream riêng, Dual-Stack IPv4/IPv6 + 2-STUN phát hiện sớm Symmetric NAT, "
        "Overlapped Pre-Preparation giảm hơn 2× độ trễ thiết lập, TLS 1.3 Certificate Pinning + HMAC, 0-RTT Resumption bền vững chống Replay Attack, "
        "Hot & Auto Connection Migration không chạy lại PAKE, bộ mô phỏng WAN zero-spin min-heap (jitter + Gilbert-Elliott burst loss + rate cap) "
        "và kết quả thực nghiệm 2 máy thật chứng minh tốc độ P2P cao hơn 4.4× so với TCP Relay công cộng."
    )
    doc.add_paragraph(
        "Hướng phát triển tiếp theo: (1) Bổ sung tùy chọn bỏ lớp mã hóa AES-GCM trùng lặp của croc sau khi hoàn tất bắt tay 1-RTT TLS 1.3 "
        "(chỉ bật khi đã xác thực khóa phiên đầy đủ để vẫn chống 0-RTT Replay) nhằm tăng thông lượng tối đa cho tệp lớn trên Windows; "
        "(2) Xây dựng UDP Blind Relay / MASQUE trung gian kết hợp QUIC Connection Migration để duy trì phiên liên tục ngay cả khi chuyển đột ngột "
        "từ Wi-Fi LAN sang 4G trong môi trường Double Symmetric NAT / CGNAT; "
        "(3) Thiết lập quy trình CI tự động (GitHub Actions chạy -race trên Windows và Linux) và đo kiểm trên Linux (nơi hỗ trợ UDP GSO=true) "
        "cũng như so sánh song song TCP vs QUIC dưới bộ suy hao tầng HĐH (tc netem)."
    )

    try:
        doc.save(str(OUT_DOCX))
        print(f"Generated academic report: {OUT_DOCX}")
    except PermissionError:
        alt = WORKSPACE_ROOT / "Bao_Cao_BTL_Croc_QUIC_Moi.docx"
        doc.save(str(alt))
        print(f"Original docx is locked/open; generated academic report at: {alt}")


if __name__ == "__main__":
    main()
