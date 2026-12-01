"""NEXARIS desktop Workbench — operational PySide6 SOC interface.

UI code is presentation-only. Network telemetry is fetched by ApiWorker in a
background QThread and delivered to widgets as immutable snapshots.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import urllib.request
import webbrowser
from pathlib import Path

from core.contracts import PLATFORM_VERSION

ROOT = Path(__file__).resolve().parent


def _load_config():
    try:
        import config_manager
        return config_manager.load_config()
    except Exception:
        return {}


def _api_base():
    cfg=_load_config(); api=cfg.get('api',{}) if isinstance(cfg,dict) else {}
    return f"http://{api.get('host','127.0.0.1')}:{int(api.get('port',8765))}"


def _start_soc():
    subprocess.Popen([sys.executable,str(ROOT.parent/'main.py'),'--soc'],cwd=str(ROOT.parent),creationflags=getattr(subprocess,'CREATE_NEW_CONSOLE',0))
    webbrowser.open(_api_base()+'/api/v1/soc')


def _start_network():
    # Kept only for legacy callers. The Workbench now starts capture in-process.
    subprocess.Popen([sys.executable,str(ROOT.parent/'main.py'),'--all'],cwd=str(ROOT.parent),creationflags=getattr(subprocess,'CREATE_NEW_CONSOLE',0))


def run():
    try:
        from PySide6.QtCore import Qt, QThread, Signal, QTimer
        from PySide6.QtGui import QAction, QColor, QPainter, QPixmap
        from PySide6.QtWidgets import QApplication,QDialog,QDialogButtonBox,QFrame,QGridLayout,QHBoxLayout,QLabel,QListWidget,QListWidgetItem,QMainWindow,QMessageBox,QPushButton,QStackedWidget,QVBoxLayout,QWidget,QTableWidget,QTableWidgetItem,QHeaderView,QLineEdit,QComboBox,QSplitter,QTextEdit,QProgressBar,QInputDialog
        from app.ui.theme import STYLE
        from app.ui.dashboard import DashboardView
        from app.ui.project_cleaner import build_cleaner_page
        from app.ui.localization import tr, current_language, set_language
        from PySide6.QtNetwork import QLocalServer, QLocalSocket
    except ImportError:
        print('PySide6 is not installed. Install with: py -3.13 -m pip install PySide6')
        return 2

    class ApiWorker(QThread):
        data_ready=Signal(object)
        def __init__(self,base_url):
            super().__init__(); self.base_url=base_url.rstrip('/'); self.mode='idle'; self.lock=threading.Lock(); self.stop_event=threading.Event(); self.last_error=None
        def set_mode(self,mode):
            with self.lock:self.mode=mode
        def stop(self): self.stop_event.set(); self.wait(2500)
        def _get(self,path):
            try:
                req=urllib.request.Request(self.base_url+path,headers={'Accept':'application/json'})
                with urllib.request.urlopen(req,timeout=.45) as r:return json.loads(r.read().decode('utf-8'))
            except Exception as exc:
                self.last_error=f'{path}: {exc}'
                return None
        def _fetch(self,mode):
            self.last_error=None
            if mode=='dashboard':
                payload={'mode':mode,'dashboard':self._get('/api/v1/dashboard'),'flows':self._get('/api/v1/flows'),'events':self._get('/api/v1/events/timeline'),'detection':self._get('/api/v1/detection')}
                online=isinstance(payload['dashboard'],dict)
            elif mode=='network':
                payload={'mode':mode,'dashboard':self._get('/api/v1/dashboard'),'flows':self._get('/api/v1/flows'),'events':self._get('/api/v1/events/timeline'),'sni':self._get('/api/v1/sni'),'servers':self._get('/api/v1/server-compare'),'health':self._get('/api/v1/health'),'platform':self._get('/api/v1/platform')}
                online=isinstance(payload['dashboard'],dict)
            elif mode == 'connections':
                payload={'mode':mode,'flows':self._get('/api/v1/flows')}
                online=isinstance(payload['flows'],list)
            elif mode == 'map':
                payload={'mode':mode,'topology':self._get('/api/v1/topology')}
                online=isinstance(payload['topology'],dict)
            elif mode == 'hosts':
                payload={'mode':mode,'hosts':self._get('/api/v1/hosts'),'dashboard':self._get('/api/v1/dashboard')}
                online=isinstance(payload['hosts'],list)
            elif mode == 'processes':
                payload={'mode':mode,'processes':self._get('/api/v1/processes'),'history':self._get('/api/v1/process-history')}
                online=isinstance(payload['processes'],list)
            elif mode == 'packets':
                payload={'mode':mode,'packets':self._get('/api/v1/packets?limit=300')}
                online=isinstance(payload['packets'],list)
            elif mode == 'forensics':
                payload={'mode':mode,'packets':self._get('/api/v1/packets?limit=200'),'audit':self._get('/api/v1/audit'),'dashboard':self._get('/api/v1/dashboard')}
                online=isinstance(payload['packets'],list)
            elif mode == 'evidence':
                payload={'mode':mode,'cases':self._get('/api/v1/cases')}
                online=isinstance(payload['cases'],list)
            elif mode == 'host_security':
                payload={'mode':mode,'hosts':self._get('/api/v1/hosts'),'processes':self._get('/api/v1/processes'),'events':self._get('/api/v1/events/timeline')}
                online=isinstance(payload['hosts'],list)
            elif mode == 'security_lab':
                payload={'mode':mode,'rules':self._get('/api/v1/rules'),'detection':self._get('/api/v1/detection'),'playbooks':self._get('/api/v1/playbooks')}
                online=isinstance(payload['rules'],list)
            elif mode == 'reports':
                payload={'mode':mode,'dashboard':self._get('/api/v1/dashboard'),'alerts':self._get('/api/v1/alerts'),'incidents':self._get('/api/v1/incidents'),'flows':self._get('/api/v1/flows')}
                online=isinstance(payload['dashboard'],dict)
            elif mode == 'export':
                payload={'mode':mode,'dashboard':self._get('/api/v1/dashboard'),'alerts':self._get('/api/v1/alerts'),'incidents':self._get('/api/v1/incidents'),'cases':self._get('/api/v1/cases')}
                online=isinstance(payload['dashboard'],dict)
            elif mode == 'settings':
                payload={'mode':mode,'platform':self._get('/api/v1/platform'),'session':self._get('/api/v1/session'),'health':self._get('/api/v1/health')}
                online=isinstance(payload['platform'],dict)
            elif mode == 'detection':
                payload={'mode':mode,'detection':self._get('/api/v1/detection'),'rules':self._get('/api/v1/rules'),'history':self._get('/api/v1/rule-history')}
                online=isinstance(payload['detection'],dict)
            elif mode == 'events':
                payload={'mode':mode,'events':self._get('/api/v1/events/timeline'),'detection':self._get('/api/v1/detection')}
                online=isinstance(payload['events'],list)
            elif mode == 'alerts':
                payload={'mode':mode,'alerts':self._get('/api/v1/alerts'),'events':self._get('/api/v1/events/timeline')}
                online=isinstance(payload['alerts'],list)
            elif mode == 'incidents':
                payload={'mode':mode,'incidents':self._get('/api/v1/incidents'),'alerts':self._get('/api/v1/alerts')}
                online=isinstance(payload['incidents'],list)
            elif mode == 'risk':
                payload={'mode':mode,'dashboard':self._get('/api/v1/dashboard'),'alerts':self._get('/api/v1/alerts'),'incidents':self._get('/api/v1/incidents')}
                online=isinstance(payload['dashboard'],dict)
            elif mode == 'timeline':
                payload={'mode':mode,'timeline':self._get('/api/v1/investigation/timeline?limit=200')}
                online=isinstance(payload['timeline'],dict)
            elif mode == 'path_origin':
                payload={'mode':mode,'attack_path':self._get('/api/v1/investigation/attack-path?depth=6'),'origin_analysis':self._get('/api/v1/investigation/origin-analysis?depth=6')}
                online=isinstance(payload['attack_path'],dict) and isinstance(payload['origin_analysis'],dict)
            else:
                payload={'mode':mode}
                online=True
            payload['api_online']=online
            payload['api_error']=self.last_error
            expected_map = {
                'dashboard': ('dashboard', dict), 'network': ('dashboard', dict),
                'connections': ('flows', list), 'map': ('topology', dict),
                'hosts': ('hosts', list), 'processes': ('processes', list),
                'packets': ('packets', list), 'forensics': ('packets', list),
                'evidence': ('cases', list), 'host_security': ('hosts', list),
                'security_lab': ('rules', (list, dict)), 'reports': ('dashboard', dict),
                'export': ('dashboard', dict), 'settings': ('platform', dict),
                'detection': ('detection', dict), 'events': ('events', list),
                'path_origin': ('attack_path', dict),
                'alerts': ('alerts', list), 'incidents': ('incidents', list),
                'risk': ('dashboard', dict), 'timeline': ('timeline', dict), 'path_origin': ('attack_path', dict),
            }
            source_specs = {
                'dashboard': (dict,), 'flows': (list,), 'events': (list,),
                'detection': (dict,), 'sni': (list,), 'servers': (list,),
                'health': (dict,), 'platform': (dict,), 'topology': (dict,),
                'hosts': (list,), 'processes': (list,), 'history': (list,),
                'packets': (list,), 'audit': (list,), 'cases': (list,),
                'rules': (list, dict), 'playbooks': (list, dict),
                'alerts': (list,), 'incidents': (list,), 'timeline': (dict,), 'attack_path': (dict,), 'origin_analysis': (dict,),
            }
            sources = payload.setdefault('sources', {})
            for key, expected_types in source_specs.items():
                if key not in payload:
                    continue
                value = payload.get(key)
                ok = isinstance(value, expected_types)
                sources[key] = {
                    'ok': ok,
                    'state': 'READY' if ok else 'DATA_ИСТОЧНИК_ERROR',
                    'expected': ' / '.join(t.__name__ for t in expected_types),
                    'error': None if ok else (self.last_error or 'invalid or unavailable response'),
                }
            if mode in expected_map:
                key, expected = expected_map[mode]
                if not isinstance(payload.get(key), expected):
                    sources[key]['primary'] = True
                    sources[key]['state'] = 'OFFLINE' if payload.get(key) is None else 'DATA_ИСТОЧНИК_ERROR'
                else:
                    sources[key]['primary'] = True
            payload['source_summary'] = {
                'ready': sum(1 for item in sources.values() if item.get('ok')),
                'failed': sum(1 for item in sources.values() if not item.get('ok')),
                'total': len(sources),
            }
            return payload
        def run(self):
            last=None
            while not self.stop_event.is_set():
                with self.lock:mode=self.mode
                if mode!='idle':self.data_ready.emit(self._fetch(mode)); last=mode
                self.stop_event.wait(.9 if mode=='dashboard' else 1.8)

    class CaptureWorker(QThread):
        started_signal = Signal()
        finished_signal = Signal(object)
        error_signal = Signal(str)

        def __init__(self, interface, parent=None):
            super().__init__(parent)
            self.interface = interface

        def run(self):
            try:
                import state
                import config_manager
                cfg = config_manager.load_config()
                api_cfg = cfg.get("api", {}) if isinstance(cfg, dict) else {}
                state.api_enabled = True
                state.api_host = str(api_cfg.get("host", "127.0.0.1"))
                state.api_port = int(api_cfg.get("port", 8765))
                self.started_signal.emit()
                from capture import start_analyzer
                start_analyzer(self.interface, interactive=False)
                self.finished_signal.emit({"packets": getattr(state, "packet_count", 0), "bytes": getattr(state, "total_bytes", 0)})
            except Exception as exc:
                try:
                    import state
                    state.capture_status = "ERROR"
                    state.capture_error = str(exc)
                except Exception:
                    pass
                self.error_signal.emit(str(exc))
                self.finished_signal.emit({"error": str(exc)})


    class Workbench(QMainWindow):
        def __init__(self):
            super().__init__(); self.setWindowTitle(f'NEXARIS Cyber Defense Platform // v{PLATFORM_VERSION}'); self.resize(1540,980); self.setMinimumSize(1250,800)
            self.capture_worker = None
            self.capture_interface = None
            self._event_cache=[]; self._event_rows=[]; self.signal_tables={}; self.signal_statuses={}; self._last={}
            # Stable internal page keys must exist before the sidebar is built.
            # The display language is handled separately by the localization layer.
            self.page_names=['Обзор','Сетевая безопасность','Соединения','Узлы','Сетевая карта','Обнаружение','События безопасности','Оповещения','Инциденты','Риск','Расследование','Path & Origin','Дела','Обозреватель пакетов','Временная шкала','Форензика','Доказательства','Реагирование','Безопасность узлов','Процессы','Лаборатория безопасности','Отчёты','Экспорт','Настройки','Очистка проекта']
            self._build_menu(); self._build_ui(); self._start_worker()
        def _build_menu(self):
            f=self.menuBar().addMenu(tr('Файл')); a=QAction(tr('Запустить сетевой анализатор'),self); a.triggered.connect(self.start_network); f.addAction(a); a=QAction(tr('Открыть Web SOC'),self); a.triggered.connect(self.open_soc); f.addAction(a); f.addSeparator(); a=QAction(tr('Выход'),self); a.triggered.connect(self.close); f.addAction(a)
            t=self.menuBar().addMenu(tr('Инструменты')); a=QAction(tr('Очистка проекта'),self); a.triggered.connect(lambda:self._select_name('Очистка проекта')); t.addAction(a)
            v=self.menuBar().addMenu(tr('Вид')); a=QAction(tr('Обзор'),self); a.triggered.connect(lambda:self._select_name('Обзор')); v.addAction(a); a=QAction(tr('Сетевая безопасность'),self); a.triggered.connect(lambda:self._select_name('Сетевая безопасность')); v.addAction(a)
            h=self.menuBar().addMenu(tr('Помощь')); a=QAction('About NEXARIS',self); a.triggered.connect(self.about); h.addAction(a)
        def _build_ui(self):
            root=QWidget(); root_l=QHBoxLayout(root); root_l.setContentsMargins(0,0,0,0); root_l.setSpacing(0)
            side=QFrame(); side.setObjectName('sidebar'); side.setMinimumWidth(235); side.setMaximumWidth(275); sl=QVBoxLayout(side); sl.setContentsMargins(14,16,14,12); sl.setSpacing(4)
            brand=QLabel('NEXARIS'); brand.setObjectName('brand'); sl.addWidget(brand); ed=QLabel(f'CYBER DEFENSE PLATFORM  //  v{PLATFORM_VERSION}'); ed.setObjectName('edition'); sl.addWidget(ed)
            self.nav=QListWidget(); self.nav.setObjectName('navigation'); self.nav.currentRowChanged.connect(self._switch)
            groups=[('Сетевая безопасность',[('⌁','Сетевая безопасность'),('↔','Соединения'),('⌂','Узлы'),('⌘','Сетевая карта')]),('Обнаружение угроз',[('△','Обнаружение'),('✦','События безопасности'),('⚠','Оповещения'),('◆','Инциденты'),('◈','Риск')]),('Расследование и доказательства',[('⌬','Расследование'),('⇢','Path & Origin'),('▣','Дела'),('≡','Обозреватель пакетов'),('◷','Временная шкала'),('⌕','Форензика'),('▤','Доказательства')]),('Реагирование',[('⛨','Реагирование')]),('Узлы и процессы',[('◉','Безопасность узлов'),('⚙','Процессы'),('□','Лаборатория безопасности')]),('Отчётность',[('▥','Отчёты'),('↥','Экспорт'),('⚙','Настройки')])]
            # Dashboard is deliberately outside section groups as the home entry.
            self._add_nav_item('▣',tr('Обзор'))
            for section,items in groups:
                header=QListWidgetItem('  '+tr(section)); header.setData(Qt.ItemDataRole.UserRole,'__SECTION__'); header.setFlags(Qt.ItemFlag.NoItemFlags); self.nav.addItem(header)
                for icon,name in items:
                    self._add_nav_item(icon,tr(name))
            sl.addWidget(self.nav,1)
            self.engine=QLabel('●  ENGINE ONLINE'); self.engine.setObjectName('engineReady'); sl.addWidget(self.engine)
            sf=QLabel('// BETTER DEFENSE TOMORROW //\n\nNetwork Engine: 43.2\nDetection Engine: 2.0'); sf.setObjectName('sidebarFooter'); sl.addWidget(sf)
            root_l.addWidget(side)
            main=QFrame(); ml=QVBoxLayout(main); ml.setContentsMargins(0,0,0,0); ml.setSpacing(0)
            top=QFrame(); top.setObjectName('topbar'); tl=QHBoxLayout(top); tl.setContentsMargins(18,8,18,8)
            title=QLabel(f'NEXARIS // CYBER DEFENSE PLATFORM v{PLATFORM_VERSION}'); title.setObjectName('topTitle'); tl.addWidget(title)
            self.telemetry_badge=QLabel('TELEMETRY  /  REAL OBSERVED DATA'); self.telemetry_badge.setObjectName('topTelemetry'); tl.addWidget(self.telemetry_badge)
            tl.addStretch(); mode=QLabel('MONITOR  /  DETECT  /  RESPOND  /  PROTECT'); mode.setObjectName('topMode'); tl.addWidget(mode); tl.addSpacing(18)
            self.top=QLabel('○ ENGINE CONNECTING'); self.top.setObjectName('topStatus'); tl.addWidget(self.top); self.sys=QLabel('CPU 0%  //  RAM 0%'); self.sys.setObjectName('systemMini'); tl.addWidget(self.sys); self.clock=QLabel('00:00:00'); self.clock.setObjectName('clock'); tl.addWidget(self.clock); b=QPushButton('OPEN SOC'); b.setObjectName('topButton'); b.clicked.connect(self.open_soc); tl.addWidget(b); ml.addWidget(top)
            self.pages=QStackedWidget(); self.page_index={}
            self.dashboard=DashboardView(__import__('PySide6.QtCore',fromlist=['*']),__import__('PySide6.QtGui',fromlist=['*']),__import__('PySide6.QtWidgets',fromlist=['*']),ROOT); self.dashboard.capture_callback=self.start_network; self.pages.addWidget(self.dashboard.page); self.page_index['Обзор']=0
            self.network=None
            for name in self.page_names[1:]:
                if name=='Сетевая безопасность':
                    from app.network_security import NetworkSecurityModule
                    self.network=NetworkSecurityModule(__import__('PySide6.QtCore',fromlist=['*']),__import__('PySide6.QtWidgets',fromlist=['*']),_api_base(),self.start_network); page=self.network.page
                else: page=self._module_page(name)
                self.page_index[name]=self.pages.addWidget(page)
            ml.addWidget(self.pages,1); root_l.addWidget(main,1); self.setCentralWidget(root); self.setStyleSheet(STYLE); self._select_name('Обзор')
            self.clock_timer=QTimer(self); self.clock_timer.timeout.connect(self._update_system); self.clock_timer.start(1000); self._update_system()
        def _add_nav_item(self,icon,name):
            # name is already the display label; resolve the stable internal page key.
            internal = next((k for k in self.page_names if tr(k) == name), name)
            it=QListWidgetItem(f'  {icon}   {name}'); it.setData(Qt.ItemDataRole.UserRole,internal); self.nav.addItem(it)
        def _select_name(self,name):
            for i in range(self.nav.count()):
                if self.nav.item(i).data(Qt.ItemDataRole.UserRole)==name:self.nav.setCurrentRow(i); return
        def _update_system(self):
            import datetime
            self.clock.setText(datetime.datetime.now().strftime('%H:%M:%S'))
            try:
                import psutil; self.sys.setText(f'CPU {psutil.cpu_percent(interval=None):.0f}%  //  RAM {psutil.virtual_memory().percent:.0f}%')
            except Exception:self.sys.setText('CPU --%  //  RAM --%')
        def _start_worker(self):
            self.api_worker=ApiWorker(_api_base()); self.api_worker.data_ready.connect(self._apply_snapshot); self.api_worker.start(); self._set_poll_mode('dashboard'); self.statusBar().showMessage('NEXARIS // telemetry worker online')
        def _module_page(self,name):
            p=QWidget(); o=QVBoxLayout(p); o.setContentsMargins(20,16,20,16); o.setSpacing(10)
            h=QLabel(name.upper()); h.setObjectName('pageTitle'); o.addWidget(h)
            s=QLabel(self._desc(name)); s.setObjectName('pageSubtitle'); o.addWidget(s)
            if name=='События безопасности': self._build_event_workspace(o); return p
            if name=='Расследование': self._build_investigation_page(o); return p
            if name=='Path & Origin': self._build_path_origin_page(o); return p
            if name=='Дела': self._build_cases_page(o); return p
            if name=='Реагирование': self._build_response_page(o); return p
            if name=='Соединения': self._build_connections_workspace(o); return p
            if name=='Сетевая карта': self._build_map_workspace(o); return p
            if name in {'Обнаружение','Оповещения','Инциденты','Риск','Временная шкала'}: self._build_signal_workspace(o,name); return p
            if name in {'Узлы','Процессы','Обозреватель пакетов','Форензика','Доказательства','Безопасность узлов','Лаборатория безопасности'}:
                self._build_real_data_page(o,name)
                return p
            if name == 'Очистка проекта':
                self.cleaner_page = build_cleaner_page(__import__('PySide6.QtCore',fromlist=['*']), __import__('PySide6.QtWidgets',fromlist=['*']), ROOT.parent, self)
                return self.cleaner_page
            if name in {'Отчёты','Экспорт','Настройки'}:
                self._build_action_data_page(o,name)
                return p
            panel=QFrame(); panel.setObjectName('panelCard'); l=QVBoxLayout(panel); t=QLabel(f'{name.upper()} WORKSPACE'); t.setObjectName('panelTitle'); l.addWidget(t)
            info=QLabel('Connected to the NEXARIS core architecture.'); info.setObjectName('panelHint'); info.setWordWrap(True); l.addWidget(info)
            row=QHBoxLayout(); b=QPushButton('ОТКРЫТЬ WEB SOC'); b.setObjectName('primary'); b.clicked.connect(self.open_soc); row.addWidget(b); b=QPushButton('ЗАПУСТИТЬ СЕТЕВОЙ АНАЛИЗАТОР'); b.clicked.connect(self.start_network); row.addWidget(b); row.addStretch(); l.addLayout(row); o.addWidget(panel,1); return p

        def _build_real_data_page(self,o,name):
            from app.ui.data_workspaces import DataTableWorkspace, fmt_bytes, fmt_time
            self.data_pages={} if not hasattr(self,'data_pages') else self.data_pages
            configs={
                'Узлы':('HOST INVENTORY','Real host intelligence from observed local telemetry.', ['HOST','FLOWS','ПАКЕТЫ','BYTES','LAST SEEN','PORTS','ПРОТОКОЛS'], lambda r:[r.get('ip','—'),r.get('flows',0),r.get('packets',0),fmt_bytes(r.get('bytes',0)),fmt_time(r.get('last_seen')),', '.join(str(x[0]) for x in (r.get('ports') or [])[:8]) or '—',', '.join(str(x[0]) for x in (r.get('protocols') or [])[:6]) or '—']),
                'Процессы':('PROCESS INTELLIGENCE','Only locally correlated processes are shown; UNKNOWN is not fabricated.', ['PROCESS','PID','NAME','HOST','FLOWS','ПАКЕТЫ','BYTES','REMOTE'], lambda r:[r.get('process_id','—'),r.get('pid','—'),r.get('process_name','UNKNOWN'),r.get('local_ip','—'),r.get('flows',0),r.get('packets',0),fmt_bytes(r.get('bytes',0)),', '.join(str(x[0]) for x in (r.get('remote_ips') or [])[:5]) or '—']),
                'Обозреватель пакетов':('PACKET EXPLORER','Recent packets from the bounded packet store. Open Packet Inspector for full layer details.', ['PACKET','TIME','DIR','PROTO','ИСТОЧНИК','НАЗНАЧЕНИЕ','BYTES'], lambda r:[r.get('packet_id','—'),fmt_time(r.get('timestamp',r.get('time'))),r.get('direction','—'),r.get('protocol','—'),r.get('src_ip','—'),r.get('dst_ip','—'),r.get('length',r.get('bytes',0))]),
                'Форензика':('FORENSICS','Metadata-only forensic view over current packets, audit records and analyzer state.', ['TYPE','ID','TIME','SUMMARY'], lambda r:[r.get('_type','—'),r.get('id','—'),fmt_time(r.get('timestamp',r.get('created_at'))),r.get('summary',r.get('description','—'))]),
                'Доказательства':('EVIDENCE VAULT','Persistent case evidence references. No payload or secret content is displayed.', ['EVIDENCE','CASE','KIND','REFERENCE','LABEL','CREATED'], lambda r:[r.get('evidence_id','—'),r.get('case_id','—'),r.get('kind','—'),r.get('ref_id','—'),r.get('label','—'),fmt_time(r.get('created_at'))]),
                'Безопасность узлов':('HOST SECURITY','Host and process correlation from the existing host/process intelligence engines.', ['TYPE','OBJECT','DETAIL','LAST SEEN'], lambda r:[r.get('_type','—'),r.get('object','—'),r.get('detail','—'),fmt_time(r.get('last_seen'))]),
                'Лаборатория безопасности':('SECURITY LAB','Read-only view of active rules, detections and defensive playbooks.', ['TYPE','ID','NAME','SEVERITY','DETAIL'], lambda r:[r.get('_type','—'),r.get('id','—'),r.get('name',r.get('title','—')),r.get('severity',r.get('risk_label','—')),r.get('detail',r.get('description','—'))]),
            }
            title,sub,cols,builder=configs[name]
            page=DataTableWorkspace(title,sub,cols,parent=self,row_builder=builder)
            self.data_pages[name]=page; o.addWidget(page,1)

        def _build_action_data_page(self,o,name):
            panel=QFrame(); panel.setObjectName('panelCard'); l=QVBoxLayout(panel)
            title=QLabel(f'{tr(name).upper()} CONTROL CENTER'); title.setObjectName('panelTitle'); l.addWidget(title)
            status=QLabel('ОЖИДАНИЕ ЖИВОЙ ТЕЛЕМЕТРИИ' if current_language()=='ru' else 'WAITING FOR LIVE TELEMETRY'); status.setObjectName('topStatus'); l.addWidget(status)
            info=QTextEdit(); info.setReadOnly(True); info.setObjectName('panelCard'); l.addWidget(info,1)
            buttons=QHBoxLayout()
            if name=='Отчёты':
                b=QPushButton('BUILD CURRENT REPORT'); b.setObjectName('primary'); b.clicked.connect(lambda:self._build_report_action(info)); buttons.addWidget(b)
                b=QPushButton('BUILD LESSONS REPORT'); b.clicked.connect(lambda:self._build_lessons_action(info)); buttons.addWidget(b)
                b=QPushButton('ОТКРЫТЬ WEB SOC'); b.clicked.connect(self.open_soc); buttons.addWidget(b)
            elif name=='Экспорт':
                b=QPushButton('EXPORT JSON / CSV'); b.setObjectName('primary'); b.clicked.connect(lambda:self._build_export_action(info)); buttons.addWidget(b)
                b=QPushButton('CREATE EVIDENCE PACK'); b.clicked.connect(lambda:self._build_evidence_action(info)); buttons.addWidget(b)
            else:
                b=QPushButton('ОБНОВИТЬ СОСТОЯНИЕ ПЛАТФОРМЫ' if current_language()=='ru' else 'REFRESH PLATFORM STATE'); b.setObjectName('primary'); b.clicked.connect(lambda:self._set_poll_mode('settings')); buttons.addWidget(b)
                if name=='Настройки':
                    lang_row=QHBoxLayout(); lang_label=QLabel(tr('Язык')); lang_row.addWidget(lang_label)
                    lang_box=QComboBox(); lang_box.addItem(tr('Русский'),'ru'); lang_box.addItem(tr('Английский'),'en'); lang_box.setCurrentIndex(0 if current_language()=='ru' else 1)
                    lang_row.addWidget(lang_box); lang_row.addStretch(); l.addLayout(lang_row)
                    def _language_changed(index):
                        lang_box.setEnabled(False)
                        set_language(lang_box.itemData(index))
                        QMessageBox.information(self, 'NEXARIS', ('Требуется перезапуск\nДля применения нового языка перезапустите NEXARIS.' if lang_box.itemData(index)=='ru' else 'Restart required\nRestart NEXARIS to apply the new language.'))
                        lang_box.setEnabled(True)
                    lang_box.currentIndexChanged.connect(_language_changed)
            buttons.addStretch(); l.addLayout(buttons); o.addWidget(panel,1)
            self.action_pages={} if not hasattr(self,'action_pages') else self.action_pages
            self.action_pages[name]=(status,info)

        def _build_report_action(self,info):
            try:
                import report
                path=report.save_report()
                info.setPlainText(f'REPORT CREATED\n{path}')
            except Exception as exc: info.setPlainText(f'REPORT ERROR\n{exc}')

        def _build_lessons_action(self,info):
            try:
                req=urllib.request.Request(_api_base()+'/api/v1/reports/lessons',headers={'Accept':'application/json'})
                with urllib.request.urlopen(req,timeout=3) as r: data=json.loads(r.read().decode('utf-8'))
                info.setPlainText(json.dumps(data,ensure_ascii=False,indent=2,default=str))
            except Exception as exc: info.setPlainText(f'LESSONS REPORT ERROR\n{exc}')

        def _build_export_action(self,info):
            try:
                import exports
                result=exports.save_exports()
                info.setPlainText(json.dumps(result,ensure_ascii=False,indent=2,default=str))
            except Exception as exc: info.setPlainText(f'EXPORT ERROR\n{exc}')

        def _build_evidence_action(self,info):
            try:
                import evidence_pack
                path=evidence_pack.create()
                info.setPlainText(f'EVIDENCE PACK CREATED\n{path}')
            except Exception as exc: info.setPlainText(f'EVIDENCE ERROR\n{exc}')

        def _desc(self,n): return {'Соединения':'Flow inventory, endpoints, ports and session state.','Узлы':'Observed hosts and passive relationships.','Сетевая карта':'Passive endpoint relationship visualization.','Path & Origin':'Observed graph paths and upstream origin candidates. No attacker attribution is inferred.', 'Обнаружение':'Rules, anomalies, indicators and flow context.','События безопасности':'Normalized events with evidence and timestamps.','Оповещения':'Detection signals awaiting investigation.','Инциденты':'Correlated security cases and evidence.','Риск':'Current risk factors and severity context.','Временная шкала':'Chronological defensive telemetry.','Расследование':'Correlated read-only workspace linking incidents, alerts, events, flows and packets.','Дела':'Persistent case management for investigations, notes, tags, ownership and evidence references.','Реагирование':'Controlled, auditable response workflow with maker-checker approval. No action is enforced automatically.','Форензика':'Evidence and investigation workspace.','Доказательства':'Evidence packs and exportable artifacts.','Процессы':'Host process visibility.','Настройки':'Workbench configuration and integrations.'}.get(n,'NEXARIS defensive security workspace.')
        def _build_investigation_page(self,o):
            panel=QFrame(); panel.setObjectName('panelCard'); l=QVBoxLayout(panel)
            title=QLabel('SOC INVESTIGATION CORE'); title.setObjectName('panelTitle'); l.addWidget(title)
            info=QLabel('Trace a security signal through the NEXARIS evidence chain: Incident → Alert → Event → Flow → Packet. The workspace is read-only and uses live local telemetry.')
            info.setObjectName('panelHint'); info.setWordWrap(True); l.addWidget(info)
            row=QHBoxLayout()
            for label,focus in [('OPEN GRAPH','graph'),('OPEN FLOWS','flows'),('OPEN EVENTS','events'),('OPEN ALERTS','alerts'),('OPEN INCIDENTS','incidents'),('OPEN TIMELINE','timeline')]:
                b=QPushButton(label); b.setObjectName('primary' if focus in {'flows','events'} else 'secondary'); b.clicked.connect(lambda _=False,f=focus:self._open_investigation_dialog(f)); row.addWidget(b)
            row.addStretch(); l.addLayout(row)
            chain=QLabel('LIVE CORRELATION  •  EVENT → ALERT → INCIDENT  •  FLOW → PACKET  •  TIMELINE')
            chain.setObjectName('topStatus'); l.addWidget(chain)
            o.addWidget(panel,1)

        def _build_path_origin_page(self,o):
            panel=QFrame(); panel.setObjectName('panelCard'); l=QVBoxLayout(panel)
            title=QLabel('ATTACK PATH / ORIGIN ANALYSIS'); title.setObjectName('panelTitle'); l.addWidget(title)
            info=QLabel('Read-only projections of the existing Investigation Graph. OBSERVED means graph relationship only; UNKNOWN means no attacker/origin attribution.')
            info.setObjectName('panelHint'); info.setWordWrap(True); l.addWidget(info)
            row=QHBoxLayout(); refresh=QPushButton('REFRESH ANALYSIS'); refresh.setObjectName('primary'); refresh.clicked.connect(lambda:self._set_poll_mode('path_origin')); row.addWidget(refresh); row.addStretch(); l.addLayout(row)
            split=QSplitter(Qt.Orientation.Horizontal)
            left=QFrame(); left.setObjectName('panelCard'); ll=QVBoxLayout(left); lh=QLabel('ATTACK PATHS'); lh.setObjectName('panelTitle'); ll.addWidget(lh); self.path_origin_paths=QTextEdit(); self.path_origin_paths.setReadOnly(True); ll.addWidget(self.path_origin_paths,1); split.addWidget(left)
            right=QFrame(); right.setObjectName('panelCard'); rl=QVBoxLayout(right); rh=QLabel('ORIGIN CANDIDATES'); rh.setObjectName('panelTitle'); rl.addWidget(rh); self.path_origin_origins=QTextEdit(); self.path_origin_origins.setReadOnly(True); rl.addWidget(self.path_origin_origins,1); split.addWidget(right); split.setSizes([620,620]); l.addWidget(split,1)
            o.addWidget(panel,1)
        def _apply_path_origin_snapshot(self,data):
            attack=data.get('attack_path') or {}; origin=data.get('origin_analysis') or {}
            self.path_origin_paths.setPlainText(json.dumps({'path_count':attack.get('path_count',0),'paths':attack.get('paths',[]),'warnings':attack.get('warnings',[])},ensure_ascii=False,indent=2,default=str))
            self.path_origin_origins.setPlainText(json.dumps({'candidate_count':len(origin.get('candidates') or []),'candidates':origin.get('candidates',[]),'warnings':origin.get('warnings',[])},ensure_ascii=False,indent=2,default=str))

        def _build_cases_page(self,o):
            split=QSplitter(Qt.Orientation.Horizontal); left=QFrame(); left.setObjectName('panelCard'); ll=QVBoxLayout(left)
            tools=QHBoxLayout(); refresh=QPushButton('REFRESH CASES'); refresh.setObjectName('secondary'); refresh.clicked.connect(self._refresh_cases); tools.addWidget(refresh)
            create=QPushButton('NEW CASE'); create.setObjectName('primary'); create.clicked.connect(self._new_case); tools.addWidget(create); tools.addStretch(); ll.addLayout(tools)
            self.case_table=QTableWidget(0,6); self.case_table.setHorizontalHeaderLabels(['CASE','STATUS','PRIORITY','ASSIGNEE','INCIDENT','UPDATED']); self.case_table.horizontalHeader().setSectionResizeMode(0,QHeaderView.ResizeMode.Stretch); self.case_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows); self.case_table.itemSelectionChanged.connect(self._case_selected); ll.addWidget(self.case_table,1); split.addWidget(left)
            right=QFrame(); right.setObjectName('panelCard'); rl=QVBoxLayout(right); self.case_title=QLabel('CASE DETAILS'); self.case_title.setObjectName('panelTitle'); rl.addWidget(self.case_title); self.case_detail=QTextEdit(); self.case_detail.setReadOnly(True); rl.addWidget(self.case_detail,1)
            row=QHBoxLayout(); self.case_progress=QPushButton('MARK IN PROGRESS'); self.case_progress.clicked.connect(lambda:self._case_update_status('IN_PROGRESS')); row.addWidget(self.case_progress); self.case_resolve=QPushButton('RESOLVE'); self.case_resolve.clicked.connect(lambda:self._case_update_status('RESOLVED')); row.addWidget(self.case_resolve); self.case_note=QPushButton('ADD NOTE'); self.case_note.clicked.connect(self._case_add_note); row.addWidget(self.case_note); self.case_graph=QPushButton('SHOW IN GRAPH'); self.case_graph.clicked.connect(lambda:self.open_investigation_graph(f"case:{self._selected_case_id}") if self._selected_case_id else None); row.addWidget(self.case_graph); row.addStretch(); rl.addLayout(row); split.addWidget(right); split.setSizes([760,620]); o.addWidget(split,1); self._case_cache=[]; self._selected_case_id=None; self._refresh_cases()

        def _build_response_page(self,o):
            try:
                from app.ui.response_workspace import ResponseWorkspace
                self.response_page=ResponseWorkspace(_api_base(),parent=self)
                o.addWidget(self.response_page,1)
            except Exception as exc:
                panel=QFrame(); panel.setObjectName('panelCard'); l=QVBoxLayout(panel)
                err=QLabel(f'RESPONSE WORKSPACE UNAVAILABLE\n{exc}'); err.setObjectName('panelHint'); err.setWordWrap(True); l.addWidget(err)
                o.addWidget(panel,1)

        def _case_api(self,path,method='GET',payload=None):
            url=_api_base()+path; data=None; headers={'Accept':'application/json'}
            if payload is not None: data=json.dumps(payload,ensure_ascii=False).encode('utf-8'); headers['Content-Type']='application/json'
            req=urllib.request.Request(url,data=data,headers=headers,method=method)
            with urllib.request.urlopen(req,timeout=2) as r: return json.loads(r.read().decode('utf-8'))

        def _refresh_cases(self):
            try:
                self._case_cache=self._case_api('/api/v1/cases') or []; self.case_table.setRowCount(len(self._case_cache))
                for i,c in enumerate(self._case_cache):
                    vals=[c.get('case_id','—'),c.get('status','—'),c.get('priority','—'),c.get('assignee') or '—',c.get('incident_id') or '—',self._fmt_time(c.get('updated_at'))]
                    for j,v in enumerate(vals): self.case_table.setItem(i,j,QTableWidgetItem(str(v)))
            except Exception as exc:
                self.case_detail.setPlainText('Case API unavailable\n'+str(exc))

        def _case_selected(self):
            items=self.case_table.selectedItems()
            if not items:return
            row=items[0].row()
            if row>=len(self._case_cache):return
            case=self._case_cache[row]; self._selected_case_id=case.get('case_id')
            try: detail=self._case_api('/api/v1/cases/'+self._selected_case_id)
            except Exception as exc: detail={'error':str(exc)}
            self.case_title.setText('CASE // '+str(self._selected_case_id)); self.case_detail.setPlainText(json.dumps(detail,ensure_ascii=False,indent=2,default=str))

        def _new_case(self):
            title,ok=QInputDialog.getText(self,'New Case','Case title:')
            if not ok or not title.strip():return
            try:
                case=self._case_api('/api/v1/cases','POST',{'title':title.strip(),'priority':'MEDIUM'})
                self._refresh_cases()
                for i,c in enumerate(self._case_cache):
                    if c.get('case_id')==case.get('case_id'): self.case_table.selectRow(i); break
            except Exception as exc: QMessageBox.warning(self,'New Case',str(exc))

        def _case_update_status(self,status):
            if not self._selected_case_id:return
            try: self._case_api('/api/v1/cases/'+self._selected_case_id+'/update','POST',{'status':status}); self._refresh_cases(); self._case_selected()
            except Exception as exc: QMessageBox.warning(self,'Case',str(exc))

        def _case_add_note(self):
            if not self._selected_case_id:return
            text,ok=QInputDialog.getMultiLineText(self,'Add Case Note','Note:')
            if not ok or not text.strip():return
            try: self._case_api('/api/v1/cases/'+self._selected_case_id+'/note','POST',{'text':text,'author':'local'}); self._case_selected(); self._refresh_cases()
            except Exception as exc: QMessageBox.warning(self,'Case Note',str(exc))

        @staticmethod
        def _fmt_time(value):
            try:
                import datetime
                return datetime.datetime.fromtimestamp(float(value)).strftime('%H:%M:%S')
            except Exception:return str(value or '—')

        def _open_investigation_dialog(self,focus='flows',context=None):
            try:
                from app.ui.investigation_workspace import InvestigationWorkspaceDialog
                dialog=InvestigationWorkspaceDialog(_api_base(), self, focus=focus, context=context)
                dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
                dialog.show(); dialog.raise_(); dialog.activateWindow()
                self._investigation_dialog=dialog
            except Exception as exc:
                QMessageBox.warning(self,'Investigation Workspace',str(exc))

        def open_investigation_graph(self,focus_id=None,search=None):
            context={}
            if focus_id: context['focus_id']=focus_id
            if search: context['search']=search
            self._open_investigation_dialog('graph',context)

        def open_case(self,case_id):
            self._select_name('Дела')
            self._refresh_cases()
            for i,case in enumerate(self._case_cache):
                if str(case.get('case_id'))==str(case_id):
                    self.case_table.selectRow(i)
                    break

        def _build_event_workspace(self,o):
            split=QSplitter(Qt.Orientation.Horizontal); left=QFrame(); left.setObjectName('panelCard'); ll=QVBoxLayout(left); filters=QHBoxLayout(); self.event_filter=QLineEdit(); self.event_filter.setPlaceholderText('FILTER EVENT TYPE / IP / DESCRIPTION...'); self.event_filter.textChanged.connect(self._filter_events); filters.addWidget(self.event_filter,1); self.event_sev=QComboBox(); self.event_sev.addItems(['ALL','INFO','LOW','MEDIUM','HIGH','CRITICAL']); self.event_sev.currentTextChanged.connect(self._filter_events); filters.addWidget(self.event_sev); ll.addLayout(filters); self.event_table=QTableWidget(0,4); self.event_table.setHorizontalHeaderLabels(['TIME','TYPE','SEVERITY','ИСТОЧНИК → НАЗНАЧЕНИЕ']); self.event_table.horizontalHeader().setSectionResizeMode(3,QHeaderView.ResizeMode.Stretch); self.event_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows); self.event_table.itemSelectionChanged.connect(self._show_selected_event); ll.addWidget(self.event_table,1); split.addWidget(left); right=QFrame(); right.setObjectName('panelCard'); rl=QVBoxLayout(right); lab=QLabel('EVENT INVESTIGATION'); lab.setObjectName('panelTitle'); rl.addWidget(lab); self.event_detail=QTextEdit(); self.event_detail.setReadOnly(True); rl.addWidget(self.event_detail,1); event_graph=QPushButton('SHOW IN GRAPH'); event_graph.clicked.connect(self._selected_event_in_graph); rl.addWidget(event_graph); split.addWidget(right); split.setSizes([780,420]); o.addWidget(split,1)
        def _build_connections_workspace(self,o):
            panel=QFrame(); panel.setObjectName('panelCard'); l=QVBoxLayout(panel); self.connections_status=QLabel('● WAITING FOR TELEMETRY'); self.connections_status.setObjectName('topStatus'); l.addWidget(self.connections_status); self.flow_table=QTableWidget(0,7); self.flow_table.setHorizontalHeaderLabels(['ИСТОЧНИК','SPORT','НАЗНАЧЕНИЕ','DPORT','PROTO','ПАКЕТЫ','BYTES']); self.flow_table.horizontalHeader().setSectionResizeMode(2,QHeaderView.ResizeMode.Stretch); self.flow_table.setAlternatingRowColors(True); l.addWidget(self.flow_table,1); o.addWidget(panel,1)
        def _build_map_workspace(self,o):
            panel=QFrame(); panel.setObjectName('panelCard'); l=QVBoxLayout(panel)
            txt=QLabel('PASSIVE RELATIONSHIP MAP'); txt.setObjectName('panelTitle'); l.addWidget(txt)
            self.map_status=QLabel('● WAITING FOR TOPOLOGY TELEMETRY'); self.map_status.setObjectName('topStatus'); l.addWidget(self.map_status)
            self.map_table=QTableWidget(0,7)
            self.map_table.setHorizontalHeaderLabels(['ИСТОЧНИК','НАЗНАЧЕНИЕ','PROTO','FLOWS','ПАКЕТЫ','BYTES','RELATION'])
            self.map_table.horizontalHeader().setSectionResizeMode(1,QHeaderView.ResizeMode.Stretch)
            self.map_table.horizontalHeader().setSectionResizeMode(6,QHeaderView.ResizeMode.Stretch)
            self.map_table.setAlternatingRowColors(True); self.map_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            self.map_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            l.addWidget(self.map_table,1)
            self.map_detail=QLabel('Select an observed relationship to inspect its metadata.'); self.map_detail.setObjectName('panelHint'); self.map_detail.setWordWrap(True); l.addWidget(self.map_detail)
            o.addWidget(panel,1)
        def _build_signal_workspace(self,o,name):
            panel=QFrame(); panel.setObjectName('panelCard'); l=QVBoxLayout(panel); status=QLabel('● WAITING FOR TELEMETRY'); status.setObjectName('topStatus'); l.addWidget(status); self.signal_statuses[name]=status; table=QTableWidget(0,5); table.setHorizontalHeaderLabels(['TIME','TYPE','SEVERITY','ENTITY','DETAIL']); table.horizontalHeader().setSectionResizeMode(4,QHeaderView.ResizeMode.Stretch); table.setAlternatingRowColors(True); l.addWidget(table,1); self.signal_tables[name]=table; o.addWidget(panel,1)
        def _filter_events(self): self._populate_event_table(self._event_cache)
        def _populate_event_table(self,events):
            q=self.event_filter.text().strip().lower(); sev=self.event_sev.currentText(); rows=[]
            for e in events:
                s=str(e.get('severity','INFO')).upper(); hay=' '.join(str(e.get(k,'')) for k in ('event_type','description','source_ip','destination_ip','event_id')).lower()
                if q and q not in hay: continue
                if sev!='ALL' and s!=sev: continue
                rows.append(e)
            self._event_rows=rows[:120]; self.event_table.setUpdatesEnabled(False); self.event_table.setRowCount(len(self._event_rows))
            for i,e in enumerate(self._event_rows):
                vals=[str(e.get('timestamp','—')),str(e.get('event_type','—')),str(e.get('severity','INFO')).upper(),f"{e.get('source_ip','—')} → {e.get('destination_ip','—')}"]
                for j,v in enumerate(vals):self.event_table.setItem(i,j,QTableWidgetItem(v))
            self.event_table.setUpdatesEnabled(True)
        def _show_selected_event(self):
            items=self.event_table.selectedItems()
            if not items:return
            row=items[0].row()
            if row<len(self._event_rows):self.event_detail.setPlainText(json.dumps(self._event_rows[row],ensure_ascii=False,indent=2,default=str))
        def _selected_event_in_graph(self):
            items=self.event_table.selectedItems()
            if not items:return
            row=items[0].row()
            if row<len(self._event_rows) and self._event_rows[row].get('event_id'):
                self.open_investigation_graph('event:'+str(self._event_rows[row]['event_id']))
        def _switch(self,row):
            if row<0:return
            name=self.nav.item(row).data(Qt.ItemDataRole.UserRole)
            if not name or str(name).startswith('__'):return
            self.pages.setCurrentIndex(self.page_index[name]); self.statusBar().showMessage(f'NEXARIS // {name.upper()}'); self._set_poll_mode(self._mode_for_page(name))
        @staticmethod
        def _mode_for_page(name):
            return {
                'Обзор':'dashboard','Сетевая безопасность':'network','Соединения':'connections','Сетевая карта':'map',
                'Обнаружение':'detection','События безопасности':'events','Оповещения':'alerts','Инциденты':'incidents','Риск':'risk','Временная шкала':'timeline',
                'Узлы':'hosts','Процессы':'processes','Обозреватель пакетов':'packets','Форензика':'forensics','Доказательства':'evidence',
                'Безопасность узлов':'host_security','Лаборатория безопасности':'security_lab','Path & Origin':'path_origin','Отчёты':'reports','Экспорт':'export','Настройки':'settings','Очистка проекта':'idle',
            }.get(name,'idle')
        def _set_poll_mode(self,mode):
            if hasattr(self,'api_worker'):self.api_worker.set_mode(mode)
        def _apply_snapshot(self,data):
            if not isinstance(data,dict):return
            if not data.get('api_online',False):
                message=data.get('api_error') or 'Local telemetry API is unavailable'
                self.engine.setText('●  ENGINE OFFLINE')
                self.top.setText('● ENGINE OFFLINE')
                self.statusBar().showMessage(f'NEXARIS // API OFFLINE // {message}')
                if hasattr(self,'dashboard'):self.dashboard.set_backend_state(False,message)
                return
            mode=data.get('mode')
            if mode=='dashboard':self.dashboard.update_telemetry(data.get('dashboard'),data.get('flows'),data.get('events'),data.get('detection'))
            elif mode=='network' and self.network:self.network.apply_snapshot(data)
            elif mode=='connections':self._refresh_flows(data.get('flows') or [])
            elif mode=='map':self._refresh_map(data.get('topology') or {})
            elif mode in {'detection','events','alerts','incidents','risk','timeline'}:self._apply_signal_snapshot(data)
            elif mode=='path_origin':self._apply_path_origin_snapshot(data)
            elif mode=='hosts':
                self._set_data_page('Узлы', data.get('hosts') or [], data.get('sources'), 'hosts')
            elif mode=='processes':
                self._set_data_page('Процессы', data.get('processes') or [], data.get('sources'), 'processes')
            elif mode=='packets':
                self._set_data_page('Обозреватель пакетов', data.get('packets') or [], data.get('sources'), 'packets')
            elif mode=='forensics':
                self._set_forensics_data(data)
            elif mode=='evidence':
                self._set_evidence_data(data.get('cases') or [], data.get('sources'))
            elif mode=='host_security':
                self._set_host_security_data(data)
            elif mode=='security_lab':
                self._set_security_lab_data(data)
            elif mode in {'reports','export','settings'}:
                self._set_action_data(data)
            # HTTP reachability is not enough: a workspace is online only when
            # its primary telemetry source returned the expected shape.
            primary = {
                'dashboard': ('dashboard', dict), 'network': ('dashboard', dict),
                'connections': ('flows', list), 'map': ('topology', dict),
                'hosts': ('hosts', list), 'processes': ('processes', list),
                'packets': ('packets', list), 'forensics': ('packets', list),
                'evidence': ('cases', list), 'host_security': ('hosts', list),
                'security_lab': ('rules', (list, dict)), 'reports': ('dashboard', dict),
                'export': ('dashboard', dict), 'settings': ('platform', dict),
                'detection': ('detection', dict), 'events': ('events', list),
                'path_origin': ('attack_path', dict),
                'alerts': ('alerts', list), 'incidents': ('incidents', list),
                'risk': ('dashboard', dict), 'timeline': ('timeline', dict), 'path_origin': ('attack_path', dict),
            }.get(mode)
            if primary:
                key, expected = primary
                if not isinstance(data.get(key), expected):
                    self.engine.setText('●  ENGINE DEGRADED // DATA ИСТОЧНИК ERROR')
                    self.top.setText('● ENGINE DEGRADED')
                    self.statusBar().showMessage(f'NEXARIS // {mode.upper()} // DATA ИСТОЧНИК ERROR')
                    return
            dashboard=data.get('dashboard') or {}
            capture_status=str(dashboard.get('capture_status') or 'IDLE').upper()
            self.engine.setText(f'●  ENGINE ONLINE // {capture_status}')
            self.top.setText(f'● ENGINE ONLINE // {capture_status}')
        def _set_data_page(self,name,records,sources=None,primary_key=None):
            page=getattr(self,'data_pages',{}).get(name)
            if page is None:
                return
            count = len(records or [])
            primary = (sources or {}).get(primary_key or '', {}) if isinstance(sources, dict) else {}
            failed = [k for k,v in (sources or {}).items() if isinstance(v,dict) and not v.get('ok')] if isinstance(sources,dict) else []
            if not primary.get('ok', True):
                status = f"● {primary.get('state','DATA ИСТОЧНИК ERROR')} // {primary_key or 'ИСТОЧНИК'}"
            elif failed:
                status = f"● PARTIAL DATA // {', '.join(failed).upper()} UNAVAILABLE"
            elif count:
                status = f"● LIVE DATA  // {count:,} OBJECTS"
            else:
                status = "● EMPTY  // NO OBSERVED DATA"
            page.set_records(records or [], status=status)

        def _set_forensics_data(self,data):
            records=[]
            for packet in data.get('packets') or []:
                records.append({'_type':'PACKET','id':packet.get('packet_id','—'),'timestamp':packet.get('timestamp'),'summary':f"{packet.get('src_ip','—')} → {packet.get('dst_ip','—')} / {packet.get('protocol','—')} / {packet.get('length',packet.get('bytes',0))} bytes"})
            for audit in data.get('audit') or []:
                records.append({'_type':'AUDIT','id':audit.get('audit_id',audit.get('id','—')),'timestamp':audit.get('timestamp',audit.get('created_at')),'summary':audit.get('action',audit.get('event_type','audit record'))})
            self._set_data_page('Форензика',records[:500], data.get('sources'), 'packets')

        def _set_evidence_data(self,cases,sources=None):
            records=[]
            for case in cases:
                for evidence in case.get('evidence') or []:
                    item=dict(evidence); item.setdefault('case_id',case.get('case_id')); records.append(item)
            self._set_data_page('Доказательства',records, sources, 'cases')

        def _set_host_security_data(self,data):
            records=[]
            for host in data.get('hosts') or []:
                records.append({'_type':'HOST','object':host.get('ip',host.get('host_id','—')),'detail':f"{host.get('packets',0):,} packets / {host.get('flows',0):,} flows / {host.get('bytes',0):,} bytes",'last_seen':host.get('last_seen')})
            for proc in data.get('processes') or []:
                records.append({'_type':'PROCESS','object':proc.get('process_id',proc.get('pid','—')),'detail':f"{proc.get('process_name','UNKNOWN')} / {proc.get('packets',0):,} packets / {proc.get('bytes',0):,} bytes",'last_seen':proc.get('last_seen')})
            self._set_data_page('Безопасность узлов',records, data.get('sources'), 'hosts')

        def _set_security_lab_data(self,data):
            records=[]
            rules = data.get('rules') or []
            if isinstance(rules, dict):
                rules = list(rules.values())
            detections = data.get('detection') or []
            if isinstance(detections, dict):
                detections = detections.get('history') or []
            playbooks = data.get('playbooks') or []
            if isinstance(playbooks, dict):
                playbooks = [{'playbook_id': key, 'name': key, 'steps': value} for key, value in playbooks.items()]
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                records.append({'_type':'RULE','id':rule.get('rule_id',rule.get('id','—')),'name':rule.get('name',rule.get('title','—')),'severity':rule.get('severity','—'),'detail':rule.get('description','')})
            for detection in detections:
                if not isinstance(detection, dict):
                    continue
                records.append({'_type':'DETECTION','id':detection.get('detection_id',detection.get('event_id','—')),'name':detection.get('title',detection.get('event_type','—')),'severity':detection.get('severity','—'),'detail':detection.get('summary',detection.get('description',''))})
            for playbook in playbooks:
                if not isinstance(playbook, dict):
                    continue
                steps = playbook.get('steps') or []
                detail = playbook.get('description') or (' • '.join(map(str, steps[:4])) if isinstance(steps, list) else str(steps))
                records.append({'_type':'PLAYBOOK','id':playbook.get('playbook_id',playbook.get('id','—')),'name':playbook.get('name',playbook.get('title','—')),'severity':playbook.get('severity','INFO'),'detail':detail})
            self._set_data_page('Лаборатория безопасности',records, data.get('sources'), 'rules')
            sources = data.get('sources') or {}
            failed = [k for k in ('detection', 'playbooks') if k in sources and not sources[k].get('ok')]
            page = self.data_pages.get('Лаборатория безопасности') if hasattr(self, 'data_pages') else None
            if page is not None and failed:
                page.status.setText('● PARTIAL DATA // ' + ', '.join(failed).upper() + ' UNAVAILABLE')

        def _set_action_data(self,data):
            mode=data.get('mode'); page=getattr(self,'action_pages',{}).get({'reports':'Отчёты','export':'Экспорт','settings':'Настройки'}.get(mode,''))
            if not page: return
            status,info=page
            sources=data.get('sources') if isinstance(data.get('sources'),dict) else {}
            failed=[k for k,v in sources.items() if isinstance(v,dict) and not v.get('ok')]
            primary={'reports':'dashboard','export':'dashboard','settings':'platform'}.get(mode)
            primary_state=sources.get(primary,{}) if primary else {}
            if isinstance(primary_state,dict) and not primary_state.get('ok',True):
                status.setText(f"● {str(primary_state.get('state','DATA ИСТОЧНИК ERROR')).upper()} // {str(primary).upper()}")
            elif failed:
                status.setText('● PARTIAL DATA // ' + ', '.join(failed).upper() + ' UNAVAILABLE')
            else:
                payload_keys={k:v for k,v in data.items() if k not in {'mode','sources','source_summary','api_online','api_error'}}
                has_content=any(bool(v) for v in payload_keys.values())
                status.setText('● LIVE DATA' if has_content else '● EMPTY  // NO OBSERVED DATA')
            if mode=='settings':
                info.setPlainText(json.dumps({'platform':data.get('platform'),'session':data.get('session'),'health':data.get('health'),'source_summary':data.get('source_summary')},ensure_ascii=False,indent=2,default=str))
            else:
                summary={k:(len(v) if isinstance(v,list) else v) for k,v in data.items() if k not in {'mode','sources'}}
                info.setPlainText(json.dumps(summary,ensure_ascii=False,indent=2,default=str))

        def _source_status(self, data, primary_key, *, empty_text='EMPTY  // NO OBSERVED DATA'):
            sources = data.get('sources') if isinstance(data, dict) else {}
            sources = sources if isinstance(sources, dict) else {}
            primary = sources.get(primary_key) if isinstance(sources.get(primary_key), dict) else {}
            if primary and not primary.get('ok', False):
                state = str(primary.get('state') or 'DATA ИСТОЧНИК ERROR').upper()
                return f'● {state} // {primary_key.upper()}'
            failed = [k for k,v in sources.items() if k != primary_key and isinstance(v,dict) and not v.get('ok')]
            if failed:
                return '● PARTIAL DATA // ' + ', '.join(failed).upper() + ' UNAVAILABLE'
            return empty_text

        def _apply_signal_snapshot(self,data):
            mode=data.get('mode')
            status=self.signal_statuses.get(mode.title() if mode else '')
            primary={'detection':'detection','events':'events','alerts':'alerts','incidents':'incidents','risk':'dashboard','timeline':'timeline'}.get(mode)
            if status is not None and primary:
                source_state=self._source_status(data, primary)
                if source_state.endswith('NO OBSERVED DATA'):
                    status.setText('● EMPTY  // NO OBSERVED DATA')
                else:
                    status.setText(source_state)

            if mode=='alerts':
                rows=data.get('alerts') or []
                if self.signal_statuses.get('Оповещения') and not any(not v.get('ok') for v in (data.get('sources') or {}).values() if isinstance(v,dict)):
                    self.signal_statuses['Оповещения'].setText(f'● LIVE DATA  // {len(rows):,} OBJECTS' if rows else '● EMPTY  // NO OBSERVED DATA')
                table=self.signal_tables.get('Оповещения')
                if table is not None:
                    table.setRowCount(len(rows[:120]))
                    for i,e in enumerate(rows[:120]):
                        vals=[str(e.get('updated_at',e.get('created_at','—'))),str(e.get('event_type','—')),str(e.get('risk_label',e.get('severity','INFO'))).upper(),str(e.get('alert_id','—')),f"{e.get('status','—')} / {e.get('risk_score',0)}/100"]
                        for j,v in enumerate(vals): table.setItem(i,j,QTableWidgetItem(v))
                self._event_cache=rows[:300]
                return
            if mode=='incidents':
                rows=data.get('incidents') or []
                if self.signal_statuses.get('Инциденты') and not any(not v.get('ok') for v in (data.get('sources') or {}).values() if isinstance(v,dict)):
                    self.signal_statuses['Инциденты'].setText(f'● LIVE DATA  // {len(rows):,} OBJECTS' if rows else '● EMPTY  // NO OBSERVED DATA')
                table=self.signal_tables.get('Инциденты')
                if table is not None:
                    table.setRowCount(len(rows[:120]))
                    for i,e in enumerate(rows[:120]):
                        vals=[str(e.get('updated_at',e.get('created_at','—'))),str(e.get('title','—')),str(e.get('severity','INFO')).upper(),str(e.get('incident_id','—')),f"{e.get('status','—')} / {e.get('risk_score',0)}/100"]
                        for j,v in enumerate(vals): table.setItem(i,j,QTableWidgetItem(v))
                self._event_cache=rows[:300]
                return
            if mode=='detection':
                raw=data.get('detection') or {}
                if isinstance(raw, dict):
                    rows=raw.get('history') or []
                else:
                    rows=raw if isinstance(raw, list) else []
                if self.signal_statuses.get('Обнаружение') and not any(not v.get('ok') for v in (data.get('sources') or {}).values() if isinstance(v,dict)):
                    self.signal_statuses['Обнаружение'].setText(f'● LIVE DATA  // {len(rows):,} OBJECTS' if rows else '● EMPTY  // NO OBSERVED DATA')
                table=self.signal_tables.get('Обнаружение')
                if table is not None:
                    table.setRowCount(len(rows[:120]))
                    for i,e in enumerate(rows[:120]):
                        vals=[str(e.get('timestamp',e.get('created_at','—'))),str(e.get('title',e.get('event_type','Обнаружение'))),str(e.get('severity','INFO')).upper(),str(e.get('detection_id',e.get('event_id','—'))),str(e.get('summary',e.get('description','—')))]
                        for j,v in enumerate(vals): table.setItem(i,j,QTableWidgetItem(v))
                self._event_cache=rows[:300]
                return
            if mode=='risk':
                rows=data.get('alerts') or []
                if self.signal_statuses.get('Риск') and not any(not v.get('ok') for v in (data.get('sources') or {}).values() if isinstance(v,dict)):
                    self.signal_statuses['Риск'].setText(f'● LIVE DATA  // {len(rows):,} OBJECTS' if rows else '● EMPTY  // NO OBSERVED DATA')
                table=self.signal_tables.get('Риск')
                if table is not None:
                    rows=sorted(rows,key=lambda x:int(x.get('risk_score',0) or 0),reverse=True)
                    table.setRowCount(len(rows[:120]))
                    for i,e in enumerate(rows[:120]):
                        vals=[str(e.get('updated_at',e.get('created_at','—'))),str(e.get('event_type','—')),str(e.get('risk_label','INFO')).upper(),str(e.get('alert_id','—')),f"{e.get('risk_score',0)}/100"]
                        for j,v in enumerate(vals): table.setItem(i,j,QTableWidgetItem(v))
                self._event_cache=rows[:300]
                return
            if mode=='timeline':
                payload=data.get('timeline') or {}
                rows=payload.get('events') if isinstance(payload,dict) else []
                if self.signal_statuses.get('Временная шкала') and not any(not v.get('ok') for v in (data.get('sources') or {}).values() if isinstance(v,dict)):
                    self.signal_statuses['Временная шкала'].setText(f'● LIVE DATA  // {len(rows):,} OBJECTS' if rows else '● EMPTY  // NO OBSERVED DATA')
                table=self.signal_tables.get('Временная шкала')
                if table is not None:
                    table.setRowCount(len(rows[:200]))
                    for i,e in enumerate(rows[:200]):
                        vals=[str(e.get('timestamp','—')),str(e.get('object_type','—')),str(e.get('severity','INFO')).upper(),str(e.get('object_id','—')),str(e.get('summary',e.get('title','—')))]
                        for j,v in enumerate(vals): table.setItem(i,j,QTableWidgetItem(v))
                self._event_cache=rows[:300]
                return
            self._apply_events_detection(data.get('events') or [],data.get('detection'))

        def _apply_events_detection(self,events,det):
            self._event_cache=events[:300]
            name=self.nav.currentItem().data(Qt.ItemDataRole.UserRole) if self.nav.currentItem() else ''
            if name=='События безопасности':self._populate_event_table(self._event_cache)
            table=self.signal_tables.get(name)
            if table is not None:
                table.setUpdatesEnabled(False); rows=events[:80]; table.setRowCount(len(rows))
                for i,e in enumerate(rows):
                    vals=[str(e.get('timestamp','—')),str(e.get('event_type','—')),str(e.get('severity','INFO')).upper(),f"{e.get('source_ip','—')} → {e.get('destination_ip','—')}",str(e.get('description','—'))]
                    for j,v in enumerate(vals):table.setItem(i,j,QTableWidgetItem(v))
                table.setUpdatesEnabled(True)
        def _refresh_flows(self,flows):
            if hasattr(self,'connections_status'):
                self.connections_status.setText(f'● LIVE DATA  // {len(flows):,} FLOWS' if flows else '● EMPTY  // NO OBSERVED FLOWS')
            if not hasattr(self,'flow_table'):return
            rows=flows[:120]; self.flow_table.setUpdatesEnabled(False); self.flow_table.setRowCount(len(rows))
            for i,f in enumerate(rows):
                vals=[f.get('src_ip','—'),f.get('src_port','—'),f.get('dst_ip','—'),f.get('dst_port','—'),f.get('protocol','—'),f.get('packets',0),f.get('bytes',0)]
                for j,v in enumerate(vals):self.flow_table.setItem(i,j,QTableWidgetItem(str(v)))
            self.flow_table.setUpdatesEnabled(True)
        def _refresh_map(self, topology):
            if not hasattr(self, 'map_table'): return
            if not isinstance(topology, dict):
                self.map_status.setText('● NO TOPOLOGY DATA')
                self.map_table.setRowCount(0)
                return
            edges = topology.get('edges') or []
            rows = edges[:300]
            self.map_table.setUpdatesEnabled(False)
            try:
                self.map_table.setRowCount(len(rows))
                for i, edge in enumerate(rows):
                    src=str(edge.get('src','—')); dst=str(edge.get('dst','—')); proto=str(edge.get('protocol','UNKNOWN'))
                    vals=[src,dst,proto,edge.get('flows',0),edge.get('packets',0),edge.get('bytes',0),f"{src} → {dst} / {proto}"]
                    for j,v in enumerate(vals): self.map_table.setItem(i,j,QTableWidgetItem(str(v)))
            finally:
                self.map_table.setUpdatesEnabled(True)
            nodes=len(topology.get('nodes') or [])
            self.map_status.setText(f'● LIVE TOPOLOGY  // {nodes:,} HOSTS  // {len(edges):,} RELATIONSHIPS  // {int(topology.get("observed_flows",0) or 0):,} FLOWS')

        def open_soc(self):
            try:_start_soc()
            except Exception as e:QMessageBox.warning(self,'Web SOC',str(e))
        def _interface_dialog(self):
            import interfaces
            dlg = QDialog(self)
            dlg.setWindowTitle('NEXARIS // Select Capture Interface')
            dlg.resize(760, 430)
            layout = QVBoxLayout(dlg)
            title = QLabel('SELECT NETWORK INTERFACE')
            title.setObjectName('pageTitle')
            layout.addWidget(title)
            hint = QLabel('Choose the adapter NEXARIS should monitor. No second NEXARIS process will be started.')
            hint.setObjectName('panelHint')
            layout.addWidget(hint)
            table = QTableWidget(0, 4)
            table.setHorizontalHeaderLabels(['TYPE', 'INTERFACE', 'IP', 'NPF'])
            table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.verticalHeader().setVisible(False)
            table.horizontalHeader().setStretchLastSection(True)
            items = []
            for iface in interfaces.get_interfaces():
                ip = interfaces.get_interface_ip(iface)
                name = interfaces.get_interface_name(iface)
                if not name or name == 'Неизвестный адаптер':
                    continue
                items.append((iface, interfaces.get_interface_type(iface), name, ip, getattr(iface, 'name', '')))
            table.setRowCount(len(items))
            for row, (_, kind, name, ip, npf) in enumerate(items):
                for col, value in enumerate((kind, name, ip, npf)):
                    table.setItem(row, col, QTableWidgetItem(str(value)))
            if items:
                preferred = next((i for i, item in enumerate(items) if item[3] not in ('нет IP', 'None', '')), 0)
                table.selectRow(preferred)
            layout.addWidget(table, 1)
            buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel | QDialogButtonBox.StandardButton.Ok)
            buttons.accepted.connect(dlg.accept)
            buttons.rejected.connect(dlg.reject)
            layout.addWidget(buttons)
            if dlg.exec() != QDialog.DialogCode.Accepted or table.currentRow() < 0:
                return None
            return items[table.currentRow()][0]

        def start_network(self):
            if self.capture_worker is not None and self.capture_worker.isRunning():
                self.stop_network()
                return
            try:
                interface = self._interface_dialog()
                if interface is None:
                    return
                self.capture_interface = interface
                self.capture_worker = CaptureWorker(interface, self)
                self.capture_worker.started_signal.connect(lambda: self._set_capture_ui(True))
                self.capture_worker.finished_signal.connect(self._capture_finished)
                self.capture_worker.error_signal.connect(lambda msg: QMessageBox.warning(self, 'Network Analyzer', msg))
                self._set_capture_ui(True, starting=True)
                self.capture_worker.start()
            except Exception as e:
                self._set_capture_ui(False)
                QMessageBox.warning(self,'Network Analyzer',str(e))

        def stop_network(self):
            try:
                import state
                state.capture_status = "STOPPING"
                state.running = False
                self._set_capture_ui(False, stopping=True)
            except Exception as e:
                QMessageBox.warning(self, 'Network Analyzer', str(e))

        def _capture_finished(self, result):
            self._set_capture_ui(False)
            if isinstance(result,dict) and result.get('error') and hasattr(self,'dashboard'):
                self.dashboard.capture_state.setText('● CAPTURE ERROR')
                self.dashboard.snapshot.setText(f"CAPTURE ERROR\n{result['error']}")
            if self.capture_worker is not None:
                self.capture_worker.deleteLater()
                self.capture_worker = None

        def _set_capture_ui(self, running, starting=False, stopping=False):
            if hasattr(self, 'dashboard'):
                self.dashboard.set_capture_state(running, starting=starting, stopping=stopping)
            if hasattr(self, 'network') and self.network is not None:
                try:
                    self.network.set_capture_state(running)
                except Exception:
                    pass

        def about(self):QMessageBox.information(self,'NEXARIS',f'NEXARIS Cyber Defense Platform v{PLATFORM_VERSION}\n\nCyberpunk / Sci-Fi / HUD presentation layer.\nObserve. Detect. Investigate. Defend.')
        def closeEvent(self,event):
            try:
                import state
                state.running = False
            except Exception:
                pass
            try:self.api_worker.stop()
            except Exception:pass
            try:
                if getattr(self,'response_page',None) is not None:
                    self.response_page.shutdown()
            except Exception:pass
            try:
                if self.capture_worker is not None:
                    self.capture_worker.wait(3000)
            except Exception:pass
            try:
                for worker in list(getattr(getattr(self, 'cleaner_page', None), '_cleaner_workers', [])):
                    if worker.isRunning():
                        worker.wait(1500)
            except Exception:pass
            event.accept()

    app=QApplication.instance() or QApplication(sys.argv)

    # Single-instance guard: launching NEXARIS.exe twice should never clone the
    # SOC window or its capture engine.
    server_name = 'NEXARIS_CyberDefense_Platform_v48'
    socket = QLocalSocket()
    socket.connectToServer(server_name)
    if socket.waitForConnected(250):
        socket.disconnectFromServer()
        return 0
    try:
        QLocalServer.removeServer(server_name)
    except Exception:
        pass
    server = QLocalServer()
    if not server.listen(server_name):
        return 0

    w=Workbench(); w.show()

    def activate_existing():
        connection = server.nextPendingConnection()
        if connection is None:
            return
        w.showNormal()
        w.raise_()
        w.activateWindow()
        connection.disconnectFromServer()

    server.newConnection.connect(activate_existing)
    app.aboutToQuit.connect(server.close)
    return app.exec()


if __name__=='__main__':raise SystemExit(run())
