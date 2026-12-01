"""NEXARIS v48.4 Cyberpunk / Sci-Fi / HUD theme.

All visual tokens live here so palette and typography can be changed without
editing widget logic.
"""

COLORS = {
    "bg": "#050611", "bg2": "#080a18", "panel": "#0a0d1a", "panel2": "#0d1122",
    "panel3": "#11152a", "border": "#24315b", "border_hot": "#7d4dff",
    "purple": "#8f35ff", "violet": "#b56cff", "blue": "#4a7dff", "cyan": "#35d9ff",
    "magenta": "#ff20d9", "pink": "#ff4da8", "green": "#58ff93", "amber": "#ffb84d",
    "red": "#ff3f7f", "text": "#f6f0ff", "muted": "#8d7da4", "dim": "#51435f",
}

STYLE = f"""
QMainWindow, QWidget {{ background:{COLORS['bg']}; color:{COLORS['text']}; font-family:'Consolas','Cascadia Mono','Segoe UI'; font-size:12px; }}
QMenuBar {{ background:#030207; color:#a997bf; border-bottom:1px solid #20102f; padding:3px; }}
QMenuBar::item {{ padding:6px 12px; }} QMenuBar::item:selected {{ background:#18082b; color:#fff; }}
QMenu {{ background:#07040c; border:1px solid #482080; color:#ddd0ed; }} QMenu::item:selected {{ background:#32105c; }}
#topbar {{ background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #070914,stop:.55 #0b0d1d,stop:1 #13091d); border-bottom:1px solid #2b3564; }}
#topTitle {{ color:#f6edff; font-size:14px; font-weight:900; letter-spacing:1.4px; }}
#topMode {{ color:#9e8bb4; font-size:11px; letter-spacing:2px; }}
#topStatus {{ color:#58ff93; font-weight:800; letter-spacing:1px; }}
#clock {{ color:#b98cff; font-size:14px; font-weight:800; letter-spacing:1px; }}
#systemMini {{ color:#8190ad; font-size:10px; }}
#loadBar {{ background:#090510; border:1px solid #30165a; height:4px; }} #loadBar::chunk {{ background:#8f35ff; }}
#sidebar {{ background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #080a16,stop:.65 #070914,stop:1 #10091b); border-right:1px solid #29345e; }}
#brand {{ color:#ffffff; font-size:22px; font-weight:950; letter-spacing:3px; }}
#edition {{ color:#7892b8; font-size:10px; letter-spacing:1.8px; }}
#sectionLabel {{ color:#7185aa; font-size:10px; font-weight:900; letter-spacing:2px; padding:8px 5px 3px; }}
#navigation {{ background:transparent; border:none; outline:none; }}
#navigation::item {{ color:#897a9a; padding:11px 9px; margin:1px 0; border:1px solid transparent; }}
#navigation::item:hover {{ color:#eee6f7; background:#0d0717; border-color:#2d1550; }}
#navigation::item:selected {{ color:#ffffff; background:#38106a; border:1px solid #a03cff; border-left:3px solid #ff20d9; padding-left:6px; }}
#badge {{ color:#ff5dc4; font-weight:900; }}
#engineReady {{ color:#58ff93; background:#03130b; border:1px solid #155b34; padding:7px 9px; letter-spacing:1px; }}
#sidebarFooter {{ color:#667898; font-size:10px; line-height:1.5; }}
#pageTitle {{ color:#f5f7ff; font-size:29px; font-weight:950; letter-spacing:2px; }}
#pageSubtitle {{ color:#8295bb; font-size:11px; letter-spacing:1.2px; }}
#metricCard {{ background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #0b0e1d,stop:1 #100a1d); border:1px solid #28345d; border-radius:4px; }}
#metricCard:hover {{ border-color:#6e7cff; background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #0e1528,stop:.55 #10132a,stop:1 #160c26); }}
#metricCard[accent="cyan"] {{ border-top:2px solid #35d9ff; }}
#metricCard[accent="blue"] {{ border-top:2px solid #4a7dff; }}
#metricCard[accent="purple"] {{ border-top:2px solid #8f35ff; }}
#metricCard[accent="magenta"] {{ border-top:2px solid #ff20d9; }}
#metricCard[accent="amber"] {{ border-top:2px solid #ffb84d; }}
#metricCard[accent="violet"] {{ border-top:2px solid #b56cff; }}
#metricIcon {{ color:#70dfff; font-size:14px; }}
#cardLabel {{ color:#91a3c8; font-size:10px; font-weight:900; letter-spacing:1.5px; }}
#metricValue {{ color:#ffffff; font-size:27px; font-weight:950; }}
#metricDelta {{ color:#7e93b8; font-size:10px; }}
#spark {{ background:transparent; }}
#panelCard {{ background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #080d1a,stop:.42 #0a1223,stop:1 #130b20); border:1px solid #2a3b67; border-radius:4px; }}
#panelTitle {{ color:#dbe7ff; font-size:12px; font-weight:950; letter-spacing:1.7px; }}
#panelHint {{ color:#7183a7; font-size:10px; letter-spacing:.8px; }}
#riskPanel {{ background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #09121f,stop:.5 #10112a,stop:1 #190b20); border:1px solid #40507e; }}
#riskText {{ color:#ffb84d; font-size:20px; font-weight:950; letter-spacing:2px; }}
#telemetryPanel {{ background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #07111d,stop:1 #0c1022); border:1px solid #243a63; border-radius:3px; }}
#telemetry_cyan {{ background:#07131b; border-left:2px solid #35d9ff; }}
#telemetry_blue {{ background:#091021; border-left:2px solid #4a7dff; }}
#telemetry_pink {{ background:#16091a; border-left:2px solid #ff4da8; }}
#telemetry_amber {{ background:#171108; border-left:2px solid #ffb84d; }}
#telemetry_violet {{ background:#110b1c; border-left:2px solid #b56cff; }}
#telemetryLabel {{ color:#8096bc; font-size:9px; font-weight:900; letter-spacing:1.4px; }}
#telemetryValue {{ color:#edf5ff; font-size:18px; font-weight:950; }}
QPushButton {{ background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #0b1222,stop:1 #160a20); color:#ddd2ea; border:1px solid #3a1c61; border-radius:4px; padding:9px 13px; }}
QPushButton:hover {{ background:#1c0b31; border-color:#a13cff; color:#fff; }}
QPushButton#primary {{ background:#5f16d4; border:1px solid #b45aff; color:#fff; font-weight:900; }}
QPushButton#primary:hover {{ background:#8b20f5; }}
QTableWidget {{ background:#060914; color:#dce7f8; font-size:11px; border:1px solid #243055; gridline-color:#131a30; alternate-background-color:#090d19; selection-background-color:#252060; }}
QHeaderView::section {{ background:#0b1324; color:#8fa5ca; border:none; border-bottom:1px solid #311652; padding:9px; font-size:10px; letter-spacing:1px; }}
QLineEdit, QComboBox {{ background:#05030a; color:#e9ddf4; border:1px solid #321650; border-radius:3px; padding:7px; }}
QLineEdit:focus, QComboBox:focus {{ border-color:#9b43ff; }}
QTextEdit, QPlainTextEdit {{ background:#040208; color:#d6c4e8; border:1px solid #2d1548; }}
QStatusBar {{ background:#020205; color:#665676; border-top:1px solid #241034; }}
QSplitter::handle {{ background:#1c0d30; }}
QScrollBar:vertical {{ background:#030207; width:8px; }} QScrollBar::handle:vertical {{ background:#32145a; min-height:20px; }}
QProgressBar {{ background:#08040f; border:1px solid #2d1451; text-align:center; color:#8d7ba2; height:5px; }} QProgressBar::chunk {{ background:#8f35ff; }}

QListWidget {{ background:#060914; color:#dce7f8; border:1px solid #243055; font-size:11px; }}
QListWidget::item {{ padding:7px 6px; border-bottom:1px solid #141d34; }}
QListWidget::item:selected {{ background:#24174b; border-left:2px solid #35d9ff; }}
QTableWidget::item {{ padding:4px; }}
#activityChart {{ border:1px solid #1d355c; border-radius:3px; }}
#investigationGraphView {{ background:#060a14; border:1px solid #293b67; border-radius:4px; }}
#graphDetails {{ background:#080d1a; border:1px solid #2a3b67; border-radius:4px; }}
#graphWarnings {{ background:#180d0c; color:#ffcf85; border:1px solid #8a5727; }}
#graphStatus {{ color:#58ff93; font-weight:900; letter-spacing:1px; }}
#explanationCompleteness {{ color:#35d9ff; border:1px solid #2a5070; padding:5px 8px; font-weight:900; }}
#timelineDetails {{ background:#080d1a; border:1px solid #2a3b67; border-radius:4px; }}
#timelineStatus {{ color:#58ff93; font-weight:900; letter-spacing:1px; }}
"""
