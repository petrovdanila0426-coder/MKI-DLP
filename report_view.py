"""Карточка отчёта МКИ-DLP. Координаты макета заданы в логических пикселях при 96 dpi."""
from datetime import datetime, timezone, timedelta

import tkinter as tk
from tkinter import font, ttk

from policy import ACTIONS, LEVELS, MODES, STATUS, TYPES
from risk import level
from policy import VERSION

MOSCOW = timezone(timedelta(hours=3), 'МСК')
INK = '#182A43'
NAVY = '#1C3656'
MUTED = '#52637A'
LINE = '#D9E3F0'
BG = '#F3F6FB'
WHITE = '#FFFFFF'
TEAL = '#06735F'
MINT = '#E3F7EF'
BLUE = '#2759BE'
PALE = '#EBF2FF'
AMBER = '#89500B'
SAND = '#FFF3D8'
RED = '#AE2C45'
ROSE = '#FDECEF'
TONES = {'LOW': (TEAL, MINT), 'MEDIUM': (AMBER, SAND),
         'HIGH': (RED, ROSE), 'CRITICAL': ('#861C48', '#F8DEEB')}
DECISIONS = {'ALLOW': (TEAL, MINT), 'ALERT': (AMBER, SAND), 'BLOCK': (RED, ROSE)}
PAGE_SIZE = 30


def report_time(value, local_zone=None):
    """SQLite CURRENT_TIMESTAMP записан в UTC. Интерфейс использует МСК независимо от настроек Windows."""
    timestamp = datetime.fromisoformat(value)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    local = timestamp.astimezone(local_zone or MOSCOW)
    utc = timestamp.astimezone(timezone.utc)
    offset = local.strftime('%z')
    return (local.strftime('%d.%m.%Y'), local.strftime('%H:%M:%S'),
            f'UTC{offset[:3]}:{offset[3:5]}', utc.strftime('%d.%m.%Y  %H:%M:%S UTC'))


def location_text(loc, name):
    path = loc.get('path', '')
    parts = [path] if path and path != name else []
    labels = [('sheet', 'Лист'), ('page', 'Страница'), ('paragraph', 'Абзац'),
              ('table', 'Таблица'), ('row', 'Строка таблицы'), ('cell', 'Ячейка')]
    parts.extend(f'{label} {loc[key]}' for key, label in labels if key in loc)
    if 'line' in loc:
        line = f"Строка {loc['line']}"
        if 'end_line' in loc:
            line=f"Строки {loc['line']}–{loc['end_line']}"
        if 'column' in loc:
            line += f", символ {loc['column']}"
        parts.append(line)
    return '\n'.join(parts) or name


def explain(hit, policy=None):
    """Объяснение на основании уже сохранённых признаков, без чтения исходного файла."""
    kind = hit['type']
    if hit.get('rule_id','').startswith(('number_', 'shape_', 'secret_', 'mobile_format', 'date_')):
        return ' '.join(hit['evidence'])
    if hit.get('rule_id') in ('linked_context','linked_split'):
        return ' '.join(hit['evidence'])
    if hit.get('rule_id') in ('linked_partial','phone_incomplete', 'pan_length', 'pan_checksum'):
        return ' '.join(hit['evidence']) + ' Баллы не начислены.'
    if kind in ('PAN', 'INN', 'SNILS'):
        length = len(hit['masked_value'].replace(' ',''))
        if kind == 'PAN':
            explanation = f'В номере {length} цифр. Контрольная сумма верна по алгоритму Луна.'
            clue = 'обозначение карты'
        elif kind == 'INN':
            explanation = 'У 12-значного ИНН совпали обе контрольные цифры.' if length == 12 else 'У 10-значного ИНН совпала контрольная цифра.'
            clue = 'пометка «ИНН»'
        else:
            explanation = 'Формат СНИЛС верен. Последние две цифры совпали с расчётным контрольным числом.'
            clue = 'пометка «СНИЛС»'
        if 'Контекст' in hit['evidence']:
            area = 'Рядом с номером или в ячейке выше по столбцу' if 'sheet' in hit['location'] else 'Рядом с номером'
            explanation += f' {area} есть {clue}.'
        return explanation
    if kind == 'PASSWORD':
        return ' '.join(hit['evidence'])+' Значение полностью скрыто.'
    return ' · '.join(hit.get('evidence', [])) or 'Для этой записи пояснение отсутствует.'


def reason_text(report):
    if report.get('reason')=='По запросу оператора':
        return 'Оператор направил объект на рассмотрение вручную. Оценка тяжести сохранена.'
    if report['encrypted']:
        return 'Часть содержимого защищена шифрованием. Проверить её не удалось.'
    if report['action']=='ALERT':
        if any(f['rule_id'].startswith('finance_') for f in report['findings']):
            return 'Обнаружены финансовые сведения. Уточните, разрешено ли раскрывать их. В очищенной копии значения будут заменены маской.'
        return ('Сохраните очищенную копию. Сверьте спорные совпадения с оригиналом.' if any(h.get('review') for h in report['findings'])
                else 'Сохраните очищенную копию, чтобы удалить найденные сведения.')
    if report['findings']:
        highest = max(report['findings'], key=lambda hit: hit['score'])
        if not highest['score'] and any(h.get('review') for h in report['findings']):
            return 'Есть неоднозначные данные. Сверьте их с оригиналом. За них баллы не начислены.'
        if not highest['score']:
            return 'Для сопоставления нужна ручная проверка.'
        why=f"Самые тяжёлые последствия раскрытия — «{TYPES[highest['type']]}», {highest['score']} из 100."
        if report.get('score') and report['score']>highest['score']:
            why=f"С учётом сочетания или количества данных тяжесть выросла с {highest['score']} до {report['score']} из 100."
        if report.get('engine') is None:
            why=f"Архивная оценка по прежним правилам — {highest['score']} из 100."
        if report['status']!='INSPECTED':
            why='Проверена лишь часть объекта. '+why
        if any(h.get('review') for h in report['findings']):
            why+=' Есть спорные совпадения. Требуется сверка с оригиналом.'
        return why
    if report['status'] != 'INSPECTED':
        return 'Остались непроверенные элементы. Причины указаны ниже.'
    return 'В проверенном тексте совпадений с действующими правилами нет.'


def metrics(report, zone=None):
    day, time, offset, _ = report_time(report['created_at'], zone)
    score = report['score']
    if score is None:
        risk, detail, color = 'Не определён', 'Проверка неполная', MUTED
    else:
        risk = f'{score} из 100'
        detail = LEVELS[report['level']] + ' уровень' if score else 'Нет значимых совпадений'
        color = TONES[report['level']][0]
        if not score and any(h.get('review') for h in report['findings']):
            detail, color = 'Нужна сверка реквизитов', AMBER
    return [
        ('Тяжесть раскрытия' if report.get('engine') else 'Прежняя оценка', risk, detail, color),
        ('Дата и время проверки', day+'  '+time, 'МСК · ' + offset, INK),
        ('Спорные находки', str(sum(bool(h.get('review')) for h in report['findings'])), 'Сверьте с оригиналом' if any(h.get('review') for h in report['findings']) else 'Сверка не нужна', INK),
        ('Шифрование', 'Обнаружено' if report['encrypted'] else 'Не обнаружено', 'Доступ к данным ограничен' if report['encrypted'] else '',
         AMBER if report['encrypted'] else INK),
    ]


def wrap_lines(text, width, measure):
    """Переносим и длинные непрерывные строки (например, SHA-256, имена файлов)."""
    result = []
    for paragraph in str(text).split('\n'):
        current = ''
        for word in paragraph.split():
            tentative = f'{current} {word}'.strip()
            if measure(tentative) <= width:
                current = tentative
                continue
            if current:
                result.append(current)
            current = word
            while measure(current) > width and len(current) > 1:
                lo, hi = 1, len(current)
                while lo+1 < hi:
                    mid = (lo+hi)//2
                    if measure(current[:mid]) <= width:
                        lo = mid
                    else:
                        hi = mid
                result.append(current[:lo])
                current = current[lo:]
        result.append(current)
    return result


class ReportLayout:
    """Расположение элементов с учётом фактических метрик шрифтов."""

    def __init__(self, surface, width, report, policy=None, zone=None):
        self.s = surface
        self.width = width
        self.left = 28 if width >= 850 else 16
        self.right = width - self.left
        self.space = self.right - self.left
        self.r = report
        self.policy = policy
        self.zone = zone

    def lines(self, value, width, size=16, strong=False):
        return wrap_lines(value, width, lambda t: self.s.measure(t, size, strong))

    def text_lines(self, x, y, lines, size=16, color=INK, bold=False):
        for line in lines:
            self.s.text(x, y, line, size, color, bold)
            y += self.s.leading(size, bold)
        return y

    def heading(self):
        title = self.lines(self.r['name'], self.space, 25, True)
        bottom = 54 + len(title)*self.s.leading(25, True)+16
        self.s.box(0, 0, self.width, bottom, NAVY)
        self.s.text(self.left, 18, 'МКИ-DLP   /   Результат проверки', 16, '#AEDAD9', True)
        status = STATUS[self.r['status']]
        sw = self.s.measure(status, 15, True)
        color = '#AFEADC' if self.r['status'] == 'INSPECTED' else '#FFD49A'
        if self.space > sw + 330:
            self.s.text(self.right-sw, 18, status, 15, color, True)
        else:
            self.s.box(0, bottom, self.width, bottom+32, NAVY)
            self.s.text(self.left, bottom-6, status, 15, color, True)
            bottom += 32
        self.text_lines(self.left, 49, title, 25, WHITE, True)
        return bottom + 16

    def decision(self, y):
        fg, bg = DECISIONS[self.r['action']]
        state=self.r.get('case_state')
        if state in ('ALLOW','ISSUED'):fg,bg=TEAL,MINT
        elif state=='CLEAN':fg,bg=BLUE,PALE
        elif state=='DELETED':fg,bg=MUTED,BG
        title = self.r.get('case_title') or ACTIONS[self.r['action']]
        head = self.lines(title, self.space-48, 21, True)
        why = self.lines(reason_text(self.r), self.space-48)
        height = 32 + self.s.leading(21, True)*len(head) + self.s.leading(16)*len(why)
        self.s.box(self.left, y, self.right, y+height, bg)
        self.s.box(self.left, y, self.left+5, y+height, fg)
        pos = self.text_lines(self.left+20, y+12, head, 21, fg, True)
        self.text_lines(self.left+20, pos+5, why)
        return y+height+14

    def cards(self, y):
        columns = 4 if self.space >= 1180 else 2 if self.space >= 545 else 1
        items = metrics(self.r, self.zone)
        gap = 12
        w = (self.space - (columns-1)*gap)/columns
        for start in range(0, len(items), columns):
            row = []
            height = 0
            for key, value, note, color in items[start:start+columns]:
                lines = self.lines(value, w-34, 21, True)
                extra = self.lines(note, w-34, 15) if note else []
                need = 29 + self.s.leading(15, True) + len(lines)*self.s.leading(21, True)
                if extra:
                    need += 3 + len(extra)*self.s.leading(15)
                height = max(height, need)
                row.append((key, lines, extra, color))
            for idx, (key, value, note, color) in enumerate(row):
                x = self.left + idx*(w+gap)
                self.s.box(x, y, x+w, y+height, WHITE, LINE)
                self.s.text(x+16, y+10, key, 15, MUTED, True)
                pos = self.text_lines(x+16, y+15+self.s.leading(15, True), value, 21, color, True)
                if note:
                    self.text_lines(x+16, pos+3, note, 15, color if key=='Тяжесть раскрытия' else MUTED)
            y += height + gap
        return y+10

    def group(self, y, title, count):
        self.s.text(self.left, y, f'{title}  ·  {count}', 20, INK, True)
        return y + self.s.leading(20, True) + 10

    def findings(self, y, page):
        data = self.r['findings']
        if not page:
            y = self.group(y, 'Результаты анализа' if any(h.get('review') and not h['score'] for h in data) else 'Найденные сведения', len(data))
        if not data:
            text = 'Совпадений не найдено.' if self.r['status']=='INSPECTED' else 'Подтверждённых совпадений нет. Проверка неполная.'
            return self.message(y, text)
        if not page:
            y=self.message(y,'Сила признаков показывает, насколько значение соответствует правилу. Это не вероятность. Балл отражает тяжесть последствий при раскрытии.')
        wide = self.space >= 850
        if wide:
            cuts = [self.left, self.left+self.space*.245, self.left+self.space*.465, self.right-92, self.right]
            self.s.box(self.left, y, self.right, y+40, '#E5ECF6')
            for x, title in zip(cuts, ('Тип и значение', 'Где найдено', 'Почему сработало правило', 'Балл')):
                self.s.text(x+13, y+9, title, 15, MUTED, True)
            y += 40
        for hit in data[page*PAGE_SIZE:(page+1)*PAGE_SIZE]:
            name = {'secret_math':'Возможный пароль', 'password_pair':'Возможный пароль', 'phone_incomplete':'Неполный телефон', 'pan_length':'Карта · неверная длина',
                    'pan_checksum':'Карта · ошибка проверки'}.get(hit['rule_id'], TYPES[hit['type']])
            if hit['rule_id']=='linked_partial': name+=' · уточнить'
            location = location_text(hit['location'], self.r['name'])
            if hit['rule_id']=='date_candidate': name='Дата · уточнить'
            rule = f"Сила признаков   {hit.get('confidence',0)} / 100"
            value = hit['masked_value']
            reason = explain(hit, self.policy)
            for item in hit['evidence']:
                if item.startswith('Однотипные') and item not in reason:
                    reason += ' '+item
            if hit.get('review') and hit['score']:
                reason += ' Требуется сверка с оригиналом.'
            start = y
            content = []
            def put(x, top, width, text, size, color=INK, bold=False):
                lines = self.lines(text, width, size, bold)
                content.append((x, top, lines, size, color, bold))
                return top + len(lines)*self.s.leading(size, bold)
            if wide:
                left = put(cuts[0]+13, y+13, cuts[1]-cuts[0]-26, name, 16, INK, True)
                left = put(cuts[0]+13, left+4, cuts[1]-cuts[0]-26, value, 16, MUTED)
                mid = put(cuts[1]+13, y+13, cuts[2]-cuts[1]-26, location, 16)
                end = put(cuts[2]+13, y+13, cuts[3]-cuts[2]-26, reason, 16)
                end = put(cuts[2]+13, end+4, cuts[3]-cuts[2]-26, rule, 14, MUTED)
                y = max(left, mid, end)+14
            else:
                x = self.left+15
                y = put(x, y+14, self.space-128, name, 17, INK, True)
                y = put(x, y+4, self.space-30, value, 16)
                y = put(x, y+5, self.space-30, location, 15, MUTED)
                y = put(x, y+10, self.space-30, reason, 16)
                y = put(x, y+5, self.space-30, rule, 14, MUTED)+14
            self.s.box(self.left, start, self.right, y, WHITE, LINE)
            for args in content:
                self.text_lines(*args)
            fg, bg = TONES[level(hit['score'])]
            text = str(hit['score']) if wide else str(hit['score'])+' / 100'
            if not hit['score'] and hit.get('review'):
                fg, bg, text = AMBER, SAND, '—'
            width = self.s.measure(text, 16, True)
            center = self.right-48 if wide else self.right-60
            self.s.box(center-width/2-12, start+10, center+width/2+12, start+41, bg)
            self.s.text(center-width/2, start+14, text, 16, fg, True)
        return y+20

    def message(self, y, text):
        lines = self.lines(text, self.space-32)
        bottom = y+len(lines)*self.s.leading(16)+24
        self.s.box(self.left, y, self.right, bottom, WHITE, LINE)
        self.text_lines(self.left+16, y+12, lines)
        return bottom+18

    def omissions(self, y, page):
        data = self.r['omissions']
        if not data:
            return y
        if not page:
            y = self.group(y, 'Непроверенные элементы', len(data))
        for item in data[page*PAGE_SIZE:(page+1)*PAGE_SIZE]:
            path = location_text(item['location'], self.r['name'])
            why = item['reason']
            if item['encrypted']:
                why += ' · Обнаружено шифрование'
            path_lines = self.lines(path, self.space-32, 16, True)
            reason_lines = self.lines(why, self.space-32)
            bottom = y + len(path_lines)*self.s.leading(16, True) + len(reason_lines)*self.s.leading(16)+29
            self.s.box(self.left, y, self.right, bottom, WHITE, LINE)
            pos = self.text_lines(self.left+16, y+12, path_lines, 16, INK, True)
            self.text_lines(self.left+16, pos+5, reason_lines, 16, AMBER)
            y = bottom
        return y+18

    def metadata(self, y):
        self.s.text(self.left, y, 'Реквизиты проверки', 20, INK, True)
        y += self.s.leading(20, True)+10
        rows = [
            ('Идентификатор проверки (UUID)', self.r['id'],
             'Уникальный номер отчёта. По нему администратор может найти проверку в журнале.'),
            ('Контрольный отпечаток объекта (SHA-256)', self.r['sha256'],
             'Вычисляется по содержимому. Повторная проверка тех же данных даёт тот же отпечаток.'),
        ]
        for title, value, note in rows:
            text = [(self.lines(title, self.space-36, 16, True), 16, INK, True),
                    (self.lines(value, self.space-36, 16), 16, TEAL, False),
                    (self.lines(note, self.space-36, 15), 15, MUTED, False)]
            bottom = y+30+sum(len(lines)*self.s.leading(size, strong) for lines, size, _, strong in text)
            self.s.box(self.left, y, self.right, bottom, WHITE, LINE)
            pos = y+11
            for lines, size, color, strong in text:
                pos = self.text_lines(self.left+16, pos, lines, size, color, strong)+4
            y = bottom
        return y+24


def screen_scale(widget):
    return max(1.0, widget.winfo_fpixels('1i')/96)


def fit_window(window, width, height):
    scale = screen_scale(window)
    w = min(int(width*scale), max(420, window.winfo_screenwidth()-60))
    h = min(int(height*scale), max(380, window.winfo_screenheight()-115))
    window.geometry(f'{w}x{h}')
    window.minsize(min(680, w), min(480, h))


class TkSurface:
    def __init__(self, canvas, scale):
        self.canvas = canvas
        self.scale = scale
        self.fonts = {}

    def face(self, size, bold):
        key = (size, bold)
        if key not in self.fonts:
            self.fonts[key] = font.Font(root=self.canvas, family='Segoe UI', size=-round(size*self.scale),
                                        weight='bold' if bold else 'normal')
        return self.fonts[key]

    def leading(self, size, bold=False):
        return self.face(size, bold).metrics('linespace')/self.scale + 3

    def measure(self, value, size, bold):
        return self.face(size, bold).measure(value)/self.scale + 3

    def box(self, x, y, right, bottom, fill, border=''):
        self.canvas.create_rectangle(x*self.scale, y*self.scale, right*self.scale, bottom*self.scale,
                                     fill=fill, outline=border)

    def text(self, x, y, value, size, color, bold=False):
        self.canvas.create_text(x*self.scale, y*self.scale, anchor='nw', text=value, fill=color,
                                font=self.face(size, bold))


class ReportWindow:
    def __init__(self, root, report, policy, copy_text, clean):
        self.copy_text = copy_text
        self.clean = clean
        self.r = report
        self.policy = policy
        self.window = ttk.Frame(root)
        self.window.pack(fill='both',expand=True)
        self.scale = screen_scale(self.window)
        self.last_width = 0
        self.pending = None
        frame = ttk.Frame(self.window)
        frame.pack(fill='both', expand=True)
        self.canvas = tk.Canvas(frame, background=BG, bd=0, highlightthickness=0, takefocus=True)
        scroll = ttk.Scrollbar(frame, command=self.canvas.yview)
        scroll.pack(side='right', fill='y')
        self.canvas.pack(fill='both', expand=True)
        self.canvas.configure(yscrollcommand=scroll.set, yscrollincrement=round(18*self.scale))
        self.surface = TkSurface(self.canvas, self.scale)
        self.inline = []
        self.canvas.bind('<Configure>', self.resize)
        self.canvas.bind('<MouseWheel>', self.wheel)
        for key, n in [('<Button-4>', -3), ('<Button-5>', 3), ('<Up>', -2), ('<Down>', 2)]:
            self.canvas.bind(key, lambda e, amount=n: self.canvas.yview_scroll(amount, 'units'))
        self.canvas.bind('<Prior>', lambda e: self.canvas.yview_scroll(-1, 'pages'))
        self.canvas.bind('<Next>', lambda e: self.canvas.yview_scroll(1, 'pages'))
        self.canvas.bind('<Home>', lambda e: self.canvas.yview_moveto(0))
        self.canvas.bind('<End>', lambda e: self.canvas.yview_moveto(1))
        self.window.bind('<Destroy>', self.cleanup, add='+')
        self.canvas.focus_set()

    def cleanup(self, event):
        if event.widget == self.window and self.pending is not None:
            self.window.after_cancel(self.pending)

    def wheel(self, event):
        amount = max(1, round(abs(event.delta)/120))
        self.canvas.yview_scroll(-3*amount if event.delta > 0 else 3*amount, 'units')

    def resize(self, event):
        if event.width == self.last_width or event.width <= 1:
            return
        self.last_width = event.width
        if self.pending is not None:
            self.window.after_cancel(self.pending)
        self.pending = self.window.after_idle(self.render)

    def toolbar(self, y):
        frame = ttk.Frame(self.canvas)
        self.canvas.create_window(self.layout.left*self.scale, y*self.scale, window=frame, anchor='nw')
        self.inline.append(frame)
        return frame

    def render(self):
        self.pending = None
        for widget in self.inline:
            widget.destroy()
        self.inline.clear()
        self.canvas.delete('all')
        width = max(300, self.last_width/self.scale)
        self.layout = ReportLayout(self.surface, width, self.r, self.policy)
        layout = self.layout
        y = layout.cards(layout.decision(layout.heading()))
        for item in self.r.get('groups',[])[:10]:
            y=layout.message(y,item)
        if self.r.get('engine') != VERSION:
            y = layout.message(y, 'Отчёт другой версии. Перед очисткой выполните новую проверку исходного объекта.')
        elif self.r['status'] != 'INSPECTED' or self.r['encrypted'] or self.r['omissions']:
            y = layout.message(y, 'Создание очищенной копии недоступно. Проверьте все элементы документа.')
        elif self.clean and self.r['findings']:
            frame = self.toolbar(y)
            ttk.Button(frame, text='Сохранить очищенную копию…', style='Primary.TButton',
                       command=lambda: self.clean(self.window)).pack(side='left')
            y += 60
        self.draw_batch('findings', 0, y)

    def draw_batch(self, key, page, y):
        # Продолжаем отрисовку без вкладок и кнопок перелистывания.
        self.pending = None
        layout = self.layout
        draw = layout.findings if key=='findings' else layout.omissions
        y = draw(y,page)
        self.canvas.configure(scrollregion=(0,0,layout.width*self.scale,y*self.scale))
        if (page+1)*PAGE_SIZE < len(self.r[key]):
            self.pending = self.window.after(8, self.draw_batch, key, page+1, y)
            return
        if key=='findings' and self.r['omissions']:
            self.draw_batch('omissions',0,y)
            return
        y = layout.metadata(y)
        frame = self.toolbar(y-12)
        narrow = layout.space < 460
        fields=[('id','UUID'),('sha256','SHA-256')]
        for key,title in fields:
            btn = ttk.Button(frame, text='Копировать '+title,
                             command=lambda k=key:self.copy_text(self.r[k]))
            btn.pack(side='top' if narrow else 'left', padx=(0,8),pady=2)
        y += 56*len(fields) if narrow else 62

        self.canvas.configure(scrollregion=(0,0,layout.width*self.scale,y*self.scale))
