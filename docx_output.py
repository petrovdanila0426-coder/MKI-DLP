"""Построение нового DOCX только из проверенных и обработанных строк."""
from collections import defaultdict
from io import BytesIO
from xml.etree import ElementTree as ET
from zipfile import ZipFile, ZIP_DEFLATED

WORD = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
RELS = "http://schemas.openxmlformats.org/package/2006/relationships"
TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"
OFFICE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"


def paragraph(parent, value):
    element = ET.SubElement(parent, 'w:p')
    run = ET.SubElement(element, 'w:r')
    props = ET.SubElement(run, 'w:rPr')
    ET.SubElement(props, 'w:sz', {'w:val': '24'})
    for line_no, line in enumerate(value.split('\n')):
        if line_no:
            ET.SubElement(run, 'w:br')
        for n, part in enumerate(line.split('\t')):
            if n:
                ET.SubElement(run, 'w:tab')
            ET.SubElement(run, 'w:t', {'xml:space': 'preserve'}).text = part


def make_docx(values):
    rows = list(values)
    sizes = defaultdict(lambda: [0, 0])
    for loc, _ in rows:
        if 'table' in loc:
            size = sizes[loc['table']]
            size[0] = max(size[0], loc['row'])
            size[1] = max(size[1], loc['cell'])
    if sum(a*b for a, b in sizes.values()) > 30000 or any(b > 63 for a, b in sizes.values()):
        raise ValueError('Слишком большая таблица.')
    doc = ET.Element('w:document', {'xmlns:w': WORD})
    body = ET.SubElement(doc, 'w:body')
    cells = {}
    seen = set()
    for where, text in rows:
        num = where.get('table')
        if num is None:
            paragraph(body, text)
            continue
        if num not in seen:
            seen.add(num)
            height, width = sizes[num]
            table = ET.SubElement(body, 'w:tbl')
            prop = ET.SubElement(table, 'w:tblPr')
            borders = ET.SubElement(prop, 'w:tblBorders')
            for side in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'):
                ET.SubElement(borders, 'w:'+side, {'w:val':'single', 'w:sz':'4', 'w:color':'A3B4C0'})
            grid = ET.SubElement(table, 'w:tblGrid')
            for _ in range(width):
                ET.SubElement(grid, 'w:gridCol', {'w:w':str(9000//width)})
            for r in range(1, height+1):
                row = ET.SubElement(table, 'w:tr')
                for c in range(1, width+1):
                    cells[num, r, c] = ET.SubElement(row, 'w:tc')
        paragraph(cells[num, where['row'], where['cell']], text)
    for cell in cells.values():
        if not len(cell):
            paragraph(cell, '')
    ET.SubElement(body, 'w:sectPr')
    types = ET.Element('Types', xmlns=TYPES)
    ET.SubElement(types, 'Default', Extension='rels', ContentType='application/vnd.openxmlformats-package.relationships+xml')
    ET.SubElement(types, 'Default', Extension='xml', ContentType='application/xml')
    ET.SubElement(types, 'Override', PartName='/word/document.xml', ContentType='application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml')
    rels = ET.Element('Relationships', xmlns=RELS)
    ET.SubElement(rels, 'Relationship', Id='rId1', Type=OFFICE, Target='word/document.xml')
    output = BytesIO()
    with ZipFile(output, 'w', ZIP_DEFLATED) as z:
        for name, element in (('[Content_Types].xml', types), ('_rels/.rels', rels), ('word/document.xml', doc)):
            z.writestr(name, ET.tostring(element, encoding='utf-8', xml_declaration=True))
    return output.getvalue()
