"""Ф3–Ф7. Автономное ядро. Исходные данные обрабатываются в памяти."""
import hashlib
from datetime import datetime, timezone
from policy import VERSION
from aggregate import combine
from math_rules import Structure
import io
import logging
import posixpath
import re
import uuid
import zipfile
import zlib
from pathlib import Path, PurePosixPath
import sys
from xml.etree import ElementTree as etree

# Встроенные компоненты подключаются без установки в системный Python.
_libs = str(Path(__file__).resolve().with_name('mki_libs.zip'))
if _libs not in sys.path:
    sys.path.insert(1, _libs)

from detectors import Scanner
from numbers_ru import label as field_label
from finance import heading as financial_heading
from recommendation import recommend
from risk import assess, score_for, level as severity_level

# Парсеры иногда включают фрагмент входного файла в предупреждение.
# Пользователь получает только наши фиксированные причины пропуска.
_pdf_log = logging.getLogger('pypdf')
_pdf_log.addHandler(logging.NullHandler())
_pdf_log.propagate = False

MAX_INPUT = 50_000_000
MAX_EXPANDED = 100_000_000
MAX_ENTRIES = 1000
MAX_DEPTH = 3
MAX_FINDINGS = 10_000

class Limit(Exception):
    pass

class BadDocument(ValueError):
    pass

def read_file(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(MAX_INPUT+1)
    if len(raw) > MAX_INPUT:
        raise ValueError('Размер превышает 50 МБ.')
    return raw

class SafeTree(etree.TreeBuilder):
    def __init__(self):
        super().__init__()
        self.depth = self.count = 0

    def doctype(self, name, pubid, system):
        raise BadDocument('Документы с DTD не поддерживаются')

    def start(self, tag, attrib):
        self.depth += 1
        self.count += 1
        if self.depth > 256 or self.count > 1_000_000:
            raise Limit('Превышено ограничение структуры XML')
        return super().start(tag, attrib)

    def end(self, tag):
        self.depth -= 1
        return super().end(tag)


def xml(raw):
    return etree.fromstring(raw, parser=etree.XMLParser(target=SafeTree()))


def local_name(node):
    return node.tag.rsplit('}', 1)[-1]


def related(base, target):
    return posixpath.normpath(target.lstrip('/') if target.startswith('/') else
                              posixpath.join(posixpath.dirname(base), target))

def relations(archive, part, read):
    filename = posixpath.join(posixpath.dirname(part), '_rels', posixpath.basename(part)+'.rels')
    root = xml(read(archive, filename))
    return {r.get('Id'):(r.get('Type', '').rsplit('/', 1)[-1], related(part, r.get('Target', '')))
            for r in root.findall('{*}Relationship') if r.get('TargetMode') != 'External'}

def decode_text(raw):
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')):
        return raw.decode('utf-16')
    try:
        return raw.decode('utf-8-sig')
    except UnicodeDecodeError:
        return raw.decode('cp1251')

def docx_parts(root, password_heading=lambda s: False):
    body = root.find('{*}body')
    if body is None:
        raise BadDocument('Отсутствует основная часть документа')
    def para_text(p):
        values = []
        for el in p.iter():
            if not isinstance(el.tag, str):
                continue
            tag = local_name(el)
            if tag == 't':
                values.append(el.text or '')
            elif tag in ('tab', 'br', 'cr'):
                values.append('\t' if tag == 'tab' else '\n')
        return ''.join(values)
    paragraph = 0
    table_number = 0
    def walk(el, place=None):
        nonlocal paragraph, table_number
        for child in el:
            if not isinstance(child.tag, str):
                continue
            tag = local_name(child)
            if tag == 'p':
                if place is None:
                    paragraph += 1
                yield para_text(child), place or {'paragraph':paragraph}, ''
            elif tag == 'tbl':
                table_number += 1
                num = table_number
                labels = {}
                for row, tr in enumerate(child.findall('{*}tr'), 1):
                    left=''
                    for col, tc in enumerate(tr.findall('{*}tc'), 1):
                        for value,loc,hint in walk(tc, {'table':num, 'row':row, 'cell':col}):
                            if loc.get('table')==num:
                                hint=labels.get(col,'') or (left if (col==2 and password_heading(left) or financial_heading(left)) else '')
                                left=value
                                if field_label(value) or password_heading(value) or financial_heading(value):
                                    labels[col]=value
                            yield value,loc,hint
            elif tag in ('sdt', 'sdtContent', 'customXml', 'ins'):
                yield from walk(child, place)
    yield from walk(body)

def rich_text(node):
    if node is None:
        return ''
    # Строка или фрагменты форматированной строки, без фонетических аннотаций.
    parts = []
    for child in node:
        if local_name(child) == 't':
            parts.append(child.text or '')
        elif local_name(child) == 'r':
            parts.extend(x.text or '' for x in child.findall('{*}t'))
    return ''.join(parts)


class Inspection:
    def __init__(self, policy):
        self.scanner = Scanner(policy)
        self.findings = []
        self.structure = Structure()
        self.omissions = []
        self.checked = False
        self.populated = {}
        self.entries = 0
        self.expanded = 0

    def found(self, hit):
        if len(self.findings) >= MAX_FINDINGS:
            raise Limit('Превышено число находок')
        hit['score'] = score_for(hit,self.scanner.policy.weights)
        hit.setdefault('confidence',None)
        hit.setdefault('review',False)
        self.findings.append(hit)

    def skip(self, place, reason, encrypted=False):
        self.omissions.append(dict(location=place, reason=reason, encrypted=encrypted))

    def scan(self, text, place, header='', state=None):
        if text.strip():
            key=place['path']
            self.populated[key]=min(2,self.populated.get(key,0)+1)
        start=len(self.findings)
        if self.scanner.scan(text, place, self.found, self.skip, header, state):
            self.checked = True
        self.structure.observe(text,place,self.findings[start:])

    def part(self, archive, member):
        info = archive.getinfo(member) if isinstance(member, str) else member
        remaining = MAX_EXPANDED-self.expanded
        if info.file_size > remaining:
            raise Limit('Превышен объём распакованных данных')
        with archive.open(info) as file:
            raw = file.read(remaining+1)
        self.expanded += len(raw)
        if self.expanded > MAX_EXPANDED:
            raise Limit('Превышен объём распакованных данных')
        return raw

    def sheet_layout(self, sheet, ws):
        """Расширение для формирования копий. Сам анализ учитывает и скрытые данные."""

    def workbook(self, archive, main, root, place):
        links = relations(archive, main, self.part)
        strings = []
        for kind, name in links.values():
            if kind == 'sharedStrings':
                strings = [rich_text(si) for si in xml(self.part(archive, name)).findall('{*}si')]
        for sheet in root.findall('{*}sheets/{*}sheet'):
            ref = next((v for k, v in sheet.attrib.items() if k.endswith('}id')), None)
            target = links.get(ref)
            sheet_place = dict(place, sheet=sheet.get('name', ''))
            if not target:
                self.skip(sheet_place, 'Повреждена ссылка на лист')
                continue
            if target[0] != 'worksheet':
                continue
            try:
                ws = xml(self.part(archive, target[1]))
                self.sheet_layout(sheet, ws)
                header = {}
                titles = {}
                prev_row,prev_col,prev_text=None,'',''
                cells = ws.iterfind('{*}sheetData/{*}row/{*}c')
                any_cell = False
                for c in cells:
                    any_cell = True
                    addr = c.get('r', '')
                    match = re.fullmatch(r'([A-Z]+)[1-9][0-9]*', addr)
                    if match is None:
                        raise BadDocument('Адрес ячейки')
                    col = match[1]
                    loc = dict(sheet_place, cell=addr)
                    value = c.findtext('{*}v')
                    kind = c.get('t')
                    if c.find('{*}f') is not None and value is None:
                        self.skip(loc, 'У формулы нет сохранённого значения')
                        continue
                    if kind == 's':
                        index = int(value)
                        if not 0 <= index < len(strings):
                            raise BadDocument('Строковый индекс')
                        text = strings[index]
                    elif kind == 'inlineStr':
                        text = rich_text(c.find('{*}is'))
                    else:
                        text = value or ''
                    row_number=addr[len(col):]
                    left=prev_text if prev_row==row_number and ((prev_col=='A' and col=='B' and self.scanner.passwords.heading(prev_text)) or financial_heading(prev_text)) else ''
                    self.scan(text,loc,titles.get(col) or left or header.get(col,''))
                    prev_row,prev_col,prev_text=row_number,col,text
                    if field_label(text) or self.scanner.passwords.heading(text) or financial_heading(text):
                        titles[col]=text
                    if text.strip():
                        header[col] = text[:65_536]
                if not any_cell:
                    self.checked = True
            except (KeyError, ValueError, TypeError, IndexError, etree.ParseError, zipfile.BadZipFile):
                self.skip(sheet_place, 'Повреждённый лист')

    def pdf(self, raw, place):
        try:
            from pypdf import PdfReader
            from pypdf.errors import DependencyError
        except ImportError:
            self.skip(place, 'Нет компонента PDF. Распакуйте весь архив программы вместе с mki_libs.zip.')
            return
        try:
            pdf = PdfReader(io.BytesIO(raw), strict=False)
        except DependencyError:
            # pypdf обращается к необязательному модулю AES при чтении заголовка шифрования.
            self.skip(place, 'Защита паролем', True)
            return
        if pdf.is_encrypted:
            self.skip(place, 'Защита паролем', True)
            return
        if not len(pdf.pages):
            self.skip(place, 'В PDF нет страниц')
        for n, page in enumerate(pdf.pages, 1):
            loc = dict(place, page=n)
            try:
                text = page.extract_text()
            except Exception:
                self.skip(loc, 'Ошибка извлечения текста PDF')
                continue
            if text.strip():
                self.scan(text, loc)
            else:
                self.skip(loc, 'Отсутствует текстовый слой')

    def detected_format(self, extension):
        """Точка проверки фактического формата перед созданием копии."""

    def visit(self, raw, path, depth=1, plain=False):
        place = {'path':path}
        suffix = PurePosixPath(path).suffix.lower()
        try:
            if plain:
                self.detected_format('.txt')
                self.scan(raw.decode('utf-8'), place)
                return
            if raw.startswith(b'%PDF-'):
                self.detected_format('.pdf')
                self.pdf(raw, place)
                return
            if zipfile.is_zipfile(io.BytesIO(raw)):
                with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                    names = set(archive.namelist())
                    if '[Content_Types].xml' in names and '_rels/.rels' in names:
                        targets = relations(archive, '', self.part)
                        main = next((v[1] for v in targets.values() if v[0] == 'officeDocument'), None)
                        if main:
                            root = xml(self.part(archive, main))
                            tag = local_name(root)
                            if tag == 'document':
                                self.detected_format('.docx')
                                state = {}
                                prev = None
                                for text, part, header in docx_parts(root,self.scanner.passwords.heading):
                                    group = (part.get('table'), part.get('row'), part.get('cell'))
                                    if group != prev:
                                        state.clear()
                                    self.scan(text, dict(place, **part), header, state)
                                    prev = group
                                if next(root.iterfind('{*}body//{*}p'), None) is None:
                                    self.checked = True
                                return
                            if tag == 'workbook':
                                self.detected_format('.xlsx')
                                self.workbook(archive, main, root, place)
                                return
                        self.skip(place, 'Неподдерживаемый формат Office')
                        return
                    if suffix in ('.docx', '.xlsx'):
                        self.skip(place, 'Повреждённый файл Office')
                        return
                    self.detected_format('.zip')
                    if depth > MAX_DEPTH:
                        self.skip(place, 'Превышена глубина вложенности ZIP')
                        return
                    items = archive.infolist()
                    if not items or all(e.is_dir() for e in items):
                        self.checked = True
                    for e in items:
                        self.entries += 1
                        if self.entries > MAX_ENTRIES:
                            raise Limit('Превышено число элементов архива')
                        if e.is_dir():
                            continue
                        location = path+'!/'+e.filename
                        if e.flag_bits & 1:
                            self.skip({'path':location}, 'Защита паролем', True)
                            continue
                        try:
                            data = self.part(archive, e)
                        except (NotImplementedError, RuntimeError, zipfile.BadZipFile, EOFError, OSError, zlib.error):
                            self.skip({'path':location}, 'Элемент ZIP не удалось прочитать')
                            continue
                        except Limit as e_limit:
                            self.skip({'path':location}, str(e_limit))
                            continue
                        self.visit(data, location, depth+1)
                return
            if suffix in ('.txt','.csv'):
                self.detected_format(suffix)
                text = decode_text(raw)
                if re.search(r'[\x00-\x08\x0e-\x1f]', text):
                    raise BadDocument('Двоичные данные в TXT')
                self.scan(text, place)
            elif suffix in ('.zip', '.docx', '.xlsx', '.pdf'):
                self.skip(place, 'Повреждённый или нечитаемый файл')
            else:
                self.skip(place, 'Неподдерживаемый формат')
        except Limit:
            raise
        except Exception:
            # В журнал и карточку не попадают сообщения парсеров с фрагментами документа.
            self.skip(place, 'Ошибка обработки или повреждённый файл')

def inspect(raw, name, version, policy, *, plain=False):
    if len(raw) > MAX_INPUT:
        raise ValueError('Размер превышает 50 МБ.')
    scan = Inspection(policy)
    try:
        scan.visit(raw, name, plain=plain)
    except Limit as error:
        scan.skip({'path':name}, str(error))
    status = 'INSPECTED'
    if scan.omissions:
        status = 'INSPECTION_PARTIAL' if scan.checked or scan.findings else 'INSPECTION_FAILED'
    encrypted = any(x['encrypted'] for x in scan.omissions)
    scan.structure.apply(policy)
    for h in scan.findings:
        if h.get('confidence') is None:h['confidence']=30
    score, level = assess(scan.findings, status)
    score,groups=combine(scan.structure,score)
    if score is not None: level=severity_level(score)
    for h in scan.findings:h.pop('_value',None)
    action, reason = recommend(policy.mode, status, scan.findings, encrypted,score)
    return dict(created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),engine=VERSION,groups=groups,id=str(uuid.uuid4()), name=name, sha256=hashlib.sha256(raw).hexdigest(),
                version_id=version, mode=policy.mode, status=status, encrypted=encrypted, score=score,
                level=level, action=action, reason=reason, findings=scan.findings, omissions=scan.omissions)
