"""Создание новой текстовой копии только из частей, пройденных штатным анализатором."""
import hashlib
import io
import os
import textwrap
import zipfile
from collections import defaultdict
from pathlib import Path, PurePosixPath

from inspection import Inspection, MAX_INPUT, inspect, Limit

MASK = '████'
EXTENSIONS = {'.csv','.docx','.xlsx','.pdf','.txt','.zip'}
INSTALL = 'Не хватает библиотеки для создания копии. Распакуйте архив программы полностью вместе с mki_libs.zip.'
INCOMPLETE = 'Копия не создана. Не все элементы удалось проверить или содержимое зашифровано.'


class RedactionError(ValueError):
    pass


class Parts:
    """Смещения исходных символов и диапазоны многострочных блоков живут только в памяти."""
    def __init__(self):
        self.items = []
        self.spans = defaultdict(list)
        self.hidden = set()

    def __call__(self, row, start, end):
        self.spans[len(self.items)-1, row].append((start,end))

    def begin_block(self, row):
        first = len(self.items)-1
        def cover(last_row):
            for i in range(first, len(self.items)):
                a = row if i == first else 1
                b = last_row if i == len(self.items)-1 else self.items[i][1].count('\n')+1
                for n in range(a,b+1):
                    self.spans[i,n].append((0,65537))
        return cover

    def cleaned(self):
        for i,(loc,text) in enumerate(self.items):
            if i in self.hidden:
                continue
            lines = text.split('\n')
            for n,line in enumerate(lines,1):
                spans = self.spans.get((i,n))
                if not spans:
                    continue
                merged = []
                for a,b in sorted(spans):
                    if merged and a <= merged[-1][1]:
                        merged[-1][1] = max(b,merged[-1][1])
                    else:
                        merged.append([a,b])
                result, cursor = [],0
                for a,b in merged:
                    result.extend([line[cursor:a], MASK])
                    cursor = b
                lines[n-1] = ''.join(result)+line[cursor:]
            yield loc,'\n'.join(lines)


class Capture(Inspection):
    def __init__(self, policy):
        super().__init__(policy)
        self.files = {}
        self.children = defaultdict(list)
        self.stack = []
        self.cells = 0

    def visit(self, raw, path, depth=1, plain=False):
        if path in self.files:
            raise RedactionError('В архиве есть совпадающие имена. Разберите архив и проверьте документы отдельно.')
        ext = '.txt' if plain else PurePosixPath(path).suffix.lower()
        if ext not in EXTENSIONS:
            raise RedactionError('Для этого расширения создание копии не поддерживается.')
        self.files[path] = (ext,Parts())
        if self.stack:
            self.children[self.stack[-1]].append(path)
        self.stack.append(path)
        try:
            super().visit(raw,path,depth,plain)
        finally:
            self.stack.pop()

    def detected_format(self, extension):
        if self.files[self.stack[-1]][0] != extension:
            raise RedactionError('Расширение и содержимое не совпадают.')

    def sheet_layout(self, sheet, ws):
        self.hidden_sheet = sheet.get('state','visible') != 'visible'
        self.hidden_rows = {row.get('r') for row in ws.iterfind('{*}sheetData/{*}row')
                            if row.get('hidden') in ('1','true')}
        self.hidden_cols = set()
        for col in ws.iterfind('{*}cols/{*}col'):
            if col.get('hidden') in ('1','true'):
                left, right = int(col.get('min')),int(col.get('max'))
                if not 1 <= left <= right <= 16384:
                    raise RedactionError('Проверка скрытых столбцов не выполнена.')
                self.hidden_cols.update(range(left,right+1))

    def scan(self, text, place, header='', state=None):
        self.cells += 1
        if self.cells > 150000 or text.count('\n')+text.count('\r') > 300000:
            raise Limit('Слишком много строк или ячеек для формирования копии.')
        parts = self.files[self.stack[-1]][1]
        if 'sheet' in place:
            address = place['cell']
            col = address.rstrip('0123456789')
            row = address[len(col):]
            if len(col)>3:
                raise RedactionError('Адрес ячейки вне допустимого диапазона.')
            number = 0
            for letter in col:
                number = number*26+ord(letter)-64
            if self.hidden_sheet or str(row) in self.hidden_rows or number in self.hidden_cols:
                parts.hidden.add(len(parts.items))
        parts.items.append((place,text.replace('\r\n','\n').replace('\r','\n')))
        start=len(self.findings)
        if self.scanner.scan(text,place,self.found,self.skip,header,state,mark=parts):
            self.checked = True
        self.structure.observe(text,place,self.findings[start:])

    def build(self, path):
        ext, parts = self.files[path]
        values = parts.cleaned()
        if ext in ('.txt','.csv'):
            return next(values, ({},''))[1].encode('utf-8')
        if ext == '.docx':
            return make_docx(values)
        if ext == '.xlsx':
            return make_xlsx(values)
        if ext == '.pdf':
            return make_pdf(values)
        output = io.BytesIO()
        with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as z:
            for i, member in enumerate(self.children[path],1):
                # Служебные поля, имена и пути архива могут сами содержать приватные данные.
                z.writestr(f'Документ_{i:03d}'+self.files[member][0],self.build(member))
                if output.tell() > MAX_INPUT:
                    raise RedactionError('Размер очищенного архива превысил 50 МБ.')
        return output.getvalue()


from docx_output import make_docx

def make_xlsx(values):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment
    book = Workbook()
    pages = {}
    seen = set()
    for where,text in values:
        name,addr = where['sheet'],where['cell']
        if name not in pages:
            ws = book.create_sheet() if pages else book.active
            ws.title = 'Лист '+str(len(pages)+1)
            pages[name] = ws
        if (name,addr) in seen or len(text)>32767:
            raise RedactionError('Обнаружен повторный адрес или превышена длина значения в ячейке.')
        seen.add((name,addr))
        cell = pages[name][addr]
        if cell.column>16384:
            raise RedactionError('Некорректный адрес ячейки.')
        cell.value = text
        cell.data_type = 's'   # Даже строки с "=" остаются текстом, без формул и внешних связей.
        cell.alignment = Alignment(wrap_text=True, vertical='top')
        pages[name].column_dimensions[cell.column_letter].width = 28
    output = io.BytesIO()
    book.save(output)
    return output.getvalue()


def make_pdf(values):
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from pypdf import PdfReader
    fonts = Path(os.environ.get('WINDIR','C:/Windows'))/'Fonts'
    options = [fonts/'arial.ttf',fonts/'segoeui.ttf',fonts/'consola.ttf',Path('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf')]
    face = next((f for f in options if f.is_file()),None)
    if not face:
        raise RedactionError('Для создания PDF нужен шрифт Arial или Segoe UI.')
    font = 'MKIText'
    if font not in pdfmetrics.getRegisteredFontNames():
        for f in options:
            if f.is_file():
                candidate = TTFont(font,str(f))
                if all(ord(c) in candidate.face.charWidths for c in MASK+'АЯяё'):
                    pdfmetrics.registerFont(candidate)
                    break
        else:
            raise RedactionError('Для PDF требуется шрифт с поддержкой кириллицы и символа маски.')
    out = io.BytesIO()
    pdf = Canvas(out, pagesize=A4, pageCompression=1)
    pdf.setTitle('Очищенная копия')
    expected = []
    for _,text in values:
        y = 787
        if any(ord(ch) not in pdfmetrics.getFont(font).face.charWidths for ch in set(text) if not ch.isspace()):
            raise RedactionError('Для некоторых символов нет глифов. Создание PDF остановлено.')
        for line in text.expandtabs(4).split('\n'):
            for chunk in textwrap.wrap(line, width=76,replace_whitespace=False,drop_whitespace=False) or ['']:
                if y < 50:
                    pdf.showPage()
                    y = 787
                size = min(11, 505/max(.01,pdfmetrics.stringWidth(chunk,font,1)))
                pdf.setFont(font,size)
                pdf.drawString(43,y,chunk)
                expected.append(chunk)
                y -= 16
        pdf.showPage()
    pdf.save()
    result = out.getvalue()
    readback = ''.join(page.extract_text() for page in PdfReader(io.BytesIO(result)).pages)
    if ''.join(readback.split()) != ''.join(''.join(expected).split()):
        raise RedactionError('Не удалось подтвердить корректный перенос текста PDF.')
    return result


def allowed(report):
    if report['status'] != 'INSPECTED' or report['encrypted'] or report['omissions']:
        raise RedactionError(INCOMPLETE)
    if not report['findings']:
        raise RedactionError('В отчёте нет совпадений для удаления.')


def build_clean(raw, report, policy, *, plain=False):
    allowed(report)
    from policy import VERSION
    if report.get('engine') != VERSION:
        raise RedactionError('Обновлены правила. Проверьте исходный объект заново.')
    if len(raw)>MAX_INPUT or hashlib.sha256(raw).hexdigest() != report['sha256']:
        raise RedactionError('Содержимое изменилось с момента проверки. Проверьте его заново.')
    try:
        job = Capture(policy)
        job.visit(raw,report['name'],plain=plain)
        job.structure.apply(policy)
        if job.omissions or not job.checked:
            raise RedactionError(INCOMPLETE)
        keys = lambda hits: [(h['type'],h['rule_id'],h['location']) for h in hits]
        if keys(job.findings) != keys(report['findings']):
            raise RedactionError('Состав совпадений изменился. Требуется новая проверка.')
        result = job.build(report['name'])
        if not result or len(result)>MAX_INPUT:
            raise RedactionError('Получена пустая копия или превышен лимит 50 МБ.')
        check = inspect(result,'copy.txt' if plain else report['name'],report['version_id'],policy)
        if check['findings'] or check['status'] != 'INSPECTED' or check['omissions']:
            raise RedactionError('Копия не прошла повторную проверку. Файл не сохранён.')
        return result
    except RedactionError:
        raise
    except ImportError:
        raise RedactionError(INSTALL) from None
    except Limit as e:
        raise RedactionError(str(e)) from None
    except Exception:
        raise RedactionError('Не удалось надёжно перенести содержимое. Копия не создана.') from None


def write_new(folder, name, data, *, plain=False, named=False):
    base = Path('Введённый текст.txt' if plain else name)
    ext = base.suffix
    if ext.lower() not in EXTENSIONS:
        raise RedactionError('Неизвестный формат.')
    for n in range(1,10001):
        tail = '' if n==1 else f' ({n})'
        dest = Path(folder)/(base.stem+('' if named else ' — очищено')+tail+ext)
        try:
            stream = dest.open('xb')
        except FileExistsError:
            continue
        try:
            with stream:
                stream.write(data)
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
        return dest
    raise RedactionError('Выберите другую папку.')
