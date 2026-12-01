"""NEXARIS AI assistant presentation widget with a lightweight typewriter effect."""
from __future__ import annotations
from pathlib import Path


def build_assistant(QtCore, QtWidgets, QtGui, parent_dir: Path, lines: list[str]):
    panel = QtWidgets.QFrame(); panel.setObjectName('aiPanel')
    lay = QtWidgets.QVBoxLayout(panel); lay.setContentsMargins(10,10,10,10); lay.setSpacing(6)
    head = QtWidgets.QHBoxLayout()
    title = QtWidgets.QLabel('NEXARIS // AI ASSISTANT'); title.setObjectName('aiTitle'); head.addWidget(title); head.addStretch()
    online = QtWidgets.QLabel('● ONLINE'); online.setObjectName('aiOnline'); head.addWidget(online); lay.addLayout(head)
    image = QtWidgets.QLabel(); image.setObjectName('avatarImage'); image.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter); image.setMinimumHeight(135)
    path = parent_dir / 'ui' / 'assets' / 'nexaris_avatar.png'; pix = QtGui.QPixmap(str(path))
    if not pix.isNull():
        image.setPixmap(pix.scaled(300,190,QtCore.Qt.AspectRatioMode.KeepAspectRatio,QtCore.Qt.TransformationMode.SmoothTransformation))
    else: image.setText('NEXARIS\nAI')
    lay.addWidget(image)
    text = QtWidgets.QLabel(); text.setObjectName('aiText'); text.setWordWrap(True); text.setMinimumHeight(55); lay.addWidget(text)
    badge = QtWidgets.QLabel('// OBSERVE • DETECT • INVESTIGATE • DEFEND //'); badge.setObjectName('cyberBadge'); badge.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter); lay.addWidget(badge)
    state={'line':0,'char':0}
    timer=QtCore.QTimer(panel)
    def tick():
        if not lines: return
        current=lines[state['line']]; state['char']+=1; text.setText(current[:state['char']])
        if state['char']>=len(current): state['line']=(state['line']+1)%len(lines); state['char']=0; timer.setInterval(850)
        else: timer.setInterval(30)
    timer.setInterval(30); timer.timeout.connect(tick); timer.start()
    panel.type_timer=timer; panel.ai_text=text
    return panel
