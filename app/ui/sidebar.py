"""Cyberpunk HUD sidebar."""
from __future__ import annotations

from core.contracts import ENGINE_VERSION, PLATFORM_VERSION


def build_sidebar(Qt, QtWidgets, sections, on_row_changed):
    side=QtWidgets.QFrame(); side.setObjectName('sidebar'); side.setMinimumWidth(235); side.setMaximumWidth(265)
    lay=QtWidgets.QVBoxLayout(side); lay.setContentsMargins(14,16,14,12); lay.setSpacing(3)
    brand=QtWidgets.QLabel('NEXARIS'); brand.setObjectName('brand'); lay.addWidget(brand)
    sub=QtWidgets.QLabel(f'CYBER DEFENSE PLATFORM  //  v{PLATFORM_VERSION}'); sub.setObjectName('edition'); lay.addWidget(sub)
    nav=QtWidgets.QListWidget(); nav.setObjectName('navigation'); nav.currentRowChanged.connect(on_row_changed)
    for section, items in sections:
        s=QtWidgets.QListWidgetItem('  ' + section); s.setData(Qt.ItemDataRole.UserRole, '__SECTION__'); s.setFlags(Qt.ItemFlag.NoItemFlags); s.setTextAlignment(Qt.AlignmentFlag.AlignLeft|Qt.AlignmentFlag.AlignVCenter); nav.addItem(s)
        for icon,name in items:
            it=QtWidgets.QListWidgetItem(f'  {icon}   {name}'); it.setData(Qt.ItemDataRole.UserRole,name); nav.addItem(it)
    lay.addWidget(nav,1)
    engine=QtWidgets.QLabel('○  ENGINE CONNECTING'); engine.setObjectName('engineReady'); lay.addWidget(engine)
    foot=QtWidgets.QLabel(f'// BETTER DEFENSE TOMORROW //\n\nNetwork Engine: {ENGINE_VERSION}\nDetection Engine: 2.0'); foot.setObjectName('sidebarFooter'); lay.addWidget(foot)
    return side,nav,engine
