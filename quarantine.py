"""Локальный карантин. Объект связывается с проверкой, владельцем и SHA-256."""
from pathlib import Path
import os
import stat
import tempfile
import hashlib
from database import ROOT, audit, encode, get_policy, load_report, write
from inspection import Inspection, Limit, inspect, read_file
from policy import VERSION
from redaction import EXTENSIONS, build_clean, write_new
from vault import Vault
import decisions

STATES={'WAIT':'У администратора','ALLOW':'Разрешена выдача','DENY':'Заблокировано',
        'CLEAN':'Только чистая копия','DELETED':'Удалено из карантина','ISSUED':'Оригинал выдан'}
STORAGE={'INPUT':'Введённый текст в карантине','COPY':'Копия в карантине. Файл на диске не перемещён.',
         'MOVED':'Файл перемещён в карантин.','MOVING':'Перенос прерван. Проверьте исходную папку.'}
SQL="""SELECT q.inspection_id AS id,q.kind,q.state,q.storage,q.comment,q.updated,q.decided_by,
i.user_id AS owner,i.name,i.sha256,i.created_at,i.score,i.status,u.login,d.login AS reviewer
FROM quarantine q JOIN inspections i ON i.id=q.inspection_id JOIN users u ON u.id=i.user_id
LEFT JOIN users d ON d.id=q.decided_by """

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def blocked(r):
    return (r['status']!='INSPECTED' or r['encrypted'] or bool(r['omissions']) or
            r['score'] is None or r['score']>=60 or r['action']=='BLOCK')

def ensure_name(name):
    if (not name or name in ('.','..') or any(c in name for c in '/\\:\x00') or
        Path(name).suffix.lower() not in EXTENSIONS or Path(name).is_reserved()):
        raise ValueError('Выберите обычный документ TXT, CSV, PDF, DOCX, XLSX или ZIP.')

def save_verified(folder, name, data, plain, *, cleaned=False):
    if not plain:ensure_name(name)
    dest=write_new(folder,'Введённый текст.txt' if plain else name,data,plain=plain,named=not cleaned)
    with dest.open('rb+') as f:
        os.fsync(f.fileno())
        if digest(f.read())!=digest(data):
            raise ValueError('Не удалось подтвердить сохранение файла. Проверьте выбранную папку.')
    return dest

def fingerprint(path):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or getattr(info,'st_file_attributes',0)&0x400:
        raise ValueError('Перемещать можно только обычные файлы без ссылок.')
    return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns)

def transfer_selected(path, identity, expected):
    """Только после явного выбора пользователя и проверки сохранённого объекта."""
    path=Path(path)
    ensure_name(path.name)
    if path.resolve().is_relative_to(ROOT):
        raise ValueError('Документы в папке программы остаются на месте. Для опыта возьмите копию вне папки МКИ.')
    if fingerprint(path)!=identity or digest(read_file(path))!=expected:
        raise ValueError('Файл изменился после проверки. Перенос отменён.')
    # Приватная промежуточная папка рядом с выбранным файлом. Подмена по
    # старому пути не приведёт к удалению нового объекта.
    tmp=Path(tempfile.mkdtemp(prefix='MKI-transfer-',dir=path.parent))
    held=tmp/path.name
    try:
        path.rename(held)
        try:
            if fingerprint(held)!=identity or digest(read_file(held))!=expected:
                raise ValueError('Перенос отменён. Содержимое изменилось.')
            held.unlink()
        except BaseException as e:
            if held.exists():
                try:
                    if os.path.lexists(path):raise FileExistsError()
                    held.rename(path)
                except OSError:
                    raise ValueError(f'Возврат по исходному пути невозможен. Файл сохранён в {held}') from e
            raise
    finally:
        try:tmp.rmdir()
        except OSError:pass

def preview(raw,name,plain,cfg):
    """Показывает извлечённый текст, не запускает приложения и макросы."""
    from report_view import location_text
    chunks=[]
    class Reader(Inspection):
        remaining=60000
        def scan(self,text,place,header='',state=None):
            part=(location_text(place,'') or 'Текст')+'\n'+text+'\n\n'
            chunks.append(part[:self.remaining])
            self.remaining-=len(part)
            if self.remaining<=0:raise Limit()
    reader=Reader(cfg)
    try:reader.visit(raw,name,plain=plain)
    except Limit:chunks.append('\n… Предпросмотр ограничен.')
    for entry in reader.omissions[:15]:
        chunks.append('\nНедоступно · '+entry['reason'])
    return ''.join(chunks) or 'Текстовый слой недоступен.'

class Quarantine:
    def __init__(self,store,vault=None):
        self.s=store
        self.db=store.db
        self.vault=vault or Vault()

    def items(self):
        actor=self.s.actor()
        args=() if actor['role']=='admin' else (actor['id'],)
        where='' if not args else ' WHERE i.user_id=? '
        return self.db.execute(SQL+where+" ORDER BY CASE q.state WHEN 'WAIT' THEN 0 WHEN 'ALLOW' THEN 1 WHEN 'CLEAN' THEN 2 ELSE 3 END,q.updated DESC,q.rowid DESC",args).fetchall()

    def row(self,rid):
        actor=self.s.actor()
        r=self.db.execute(SQL+' WHERE q.inspection_id=?',(rid,)).fetchone()
        if not r or (actor['role']!='admin' and actor['id']!=r['owner']):
            raise PermissionError('Нет доступа к заявке.')
        return r

    @staticmethod
    def binding(rid,owner,kind,name,sha):
        return encode(['MKI6',rid,owner,kind,name,sha]).encode()

    def submit(self,r,owner,raw,plain,*,request=False):
        actor=self.s.actor('operator')
        if actor['id']!=owner:raise PermissionError('Учетная запись изменилась.')
        if not plain:ensure_name(r['name'])
        if digest(raw)!=r['sha256'] or r['engine']!=VERSION:
            raise ValueError('Данные после проверки изменились.')
        case=None
        if request and not blocked(r):
            r=dict(r,action='BLOCK',reason='По запросу оператора')
        if blocked(r):
            kind='TEXT' if plain else 'FILE'
            body=self.binding(r['id'],owner,kind,r['name'],r['sha256'])+b'\n'+raw
            protected=self.vault.lock(body)
            if self.vault.unlock(protected)!=body:
                raise ValueError('Карантин недоступен. Исходные данные сохранены на месте.')
            case=(kind,protected)
        self.s.save(r,owner,quarantine=case)
        return bool(case)

    def _open(self,r):
        payload=self.db.execute('SELECT payload FROM quarantine WHERE inspection_id=?',(r['id'],)).fetchone()[0]
        if not payload:raise ValueError('Оригинал больше не хранится в карантине.')
        head,sep,raw=self.vault.unlock(payload).partition(b'\n')
        if not sep or head!=self.binding(r['id'],r['owner'],r['kind'],r['name'],r['sha256']) or digest(raw)!=r['sha256']:
            raise ValueError('Нарушена целостность объекта. Выдача запрещена.')
        return raw

    def move(self,rid,path,identity,*,confirmed=False):
        a=self.s.actor('operator')
        r=self.row(rid)
        if not confirmed or r['kind']!='FILE' or r['state']!='WAIT' or r['storage']!='COPY' or r['status']!='INSPECTED':
            raise PermissionError('Перемещение недоступно.')
        if Path(path).name!=r['name'] or Path(path).resolve().is_relative_to(self.s.path.parent):
            raise ValueError('Проверьте выбранное имя и расположение файла.')
        self._open(r)  # читаем уже зафиксированную в БД копию
        with write(self.db):
            self.db.execute("UPDATE quarantine SET storage='MOVING' WHERE inspection_id=?",(rid,))
            audit(self.db,a['login'],'Подтверждён перенос',rid)
        try:
            transfer_selected(path,identity,r['sha256'])
        except (ValueError,OSError):
            with write(self.db):
                self.db.execute("UPDATE quarantine SET storage='COPY' WHERE inspection_id=?",(rid,))
                audit(self.db,a['login'],'Перенос не завершён',rid)
            raise
        with write(self.db):
            self.db.execute("UPDATE quarantine SET storage='MOVED' WHERE inspection_id=?",(rid,))
            audit(self.db,a['login'],'Файл перемещён в карантин',rid)

    def report(self,rid):
        r=self.row(rid)
        result=load_report(self.db,rid)
        result['case_title']='Карантин · '+STATES[r['state']]
        result['case_state']=r['state']
        return result

    def review(self,rid):
        a=self.s.actor('admin')
        r=self.row(rid)
        if a['id']==r['owner']:raise PermissionError('Нельзя рассматривать собственную заявку.')
        raw=self._open(r)
        with write(self.db):audit(self.db,a['login'],'Просмотр оригинала',rid)
        return raw,r['name'],r['kind']=='TEXT',get_policy(self.db)[1]

    def _approval(self,r,decision,reviewer,v):
        return encode([r['id'],r['owner'],r['kind'],r['sha256'],r['name'],decision,reviewer,v,VERSION]).encode()

    def recheck(self,rid):
        a=self.s.actor('admin')
        r=self.row(rid)
        if a['id']==r['owner']:raise PermissionError('Нельзя рассматривать собственную заявку.')
        result=inspect(self._open(r),r['name'],*get_policy(self.db),plain=r['kind']=='TEXT')
        with write(self.db):audit(self.db,a['login'],'Повторная проверка',rid)
        result.update(created_at=r['created_at'],case_title='Повторная проверка · текущие правила',id=rid)
        return result

    def decide(self,rid,decision,comment,*,confirm_delete=False):
        a=self.s.actor('admin')
        r=self.row(rid)
        if r['owner']==a['id']:raise PermissionError('Нельзя принимать решение по собственной заявке.')
        if r['state'] in ('ISSUED','DELETED'):raise ValueError('Заявка уже закрыта.')
        if decision not in ('ALLOW','DENY','DELETED','CLEAN','WAIT') or decision==r['state']:
            raise ValueError('Выберите новое решение.')
        if decision=='DELETED' and not confirm_delete:raise ValueError('Необходимо подтвердить удаление.')
        decisions.validate(decision,comment)
        if decision not in decisions.options(r['state'],self.report(rid)):
            raise ValueError('Для этой заявки действие недоступно.')
        approval=None
        if decision in ('ALLOW','CLEAN'):
            if r['state']!='WAIT':raise ValueError('Сначала верните объект на рассмотрение.')
            v,cfg=get_policy(self.db)
            raw=self._open(r)
            plain=r['kind']=='TEXT'
            current=inspect(raw,r['name'],v,cfg,plain=plain)
            if current['status']!='INSPECTED' or current['omissions'] or current['encrypted'] or r['status']!='INSPECTED':
                raise ValueError('Объект не проверен полностью. Выдача запрещена.')
            if decision=='CLEAN':
                build_clean(raw,current,cfg,plain=plain)
            approval=self.vault.lock(self._approval(r,decision,a['id'],v))
        with write(self.db):
            changed=self.db.execute("""UPDATE quarantine SET state=?,approval=?,decided_by=?,comment=?,
                payload=CASE WHEN ?='DELETED' THEN NULL ELSE payload END,updated=CURRENT_TIMESTAMP
                WHERE inspection_id=? AND state=?""",
                (decision,approval,a['id'],comment.strip(),decision,rid,r['state']))
            if not changed.rowcount:raise ValueError('Обновите список заявок.')
            audit(self.db,a['login'],STATES[decision]+' | '+comment,rid)

    def issue(self,rid,folder,*,cleaned):
        a=self.s.actor('operator')
        r=self.row(rid)
        need='CLEAN' if cleaned else 'ALLOW'
        if r['state']!=need or not r['decided_by'] or r['decided_by']==a['id']:
            raise PermissionError('Нет разрешения на выдачу этой версии объекта.')
        v,cfg=get_policy(self.db)
        approval=self.db.execute('SELECT approval FROM quarantine WHERE inspection_id=?',(rid,)).fetchone()[0]
        if not approval or self.vault.unlock(approval)!=self._approval(r,need,r['decided_by'],v):
            raise ValueError('Условия разрешения изменились. Требуется повторное решение администратора.')
        raw=self._open(r)
        plain=r['kind']=='TEXT'
        result=inspect(raw,r['name'],v,cfg,plain=plain)
        if result['status']!='INSPECTED' or result['encrypted'] or result['omissions']:
            raise PermissionError('Не все элементы проверены.')
        if cleaned:
            raw=build_clean(raw,result,cfg,plain=plain)
        with write(self.db):
            if self.row(rid)['state']!=need:raise PermissionError('Разрешение отозвано.')
            dest=save_verified(folder,r['name'],raw,plain,cleaned=cleaned)
            if not cleaned:
                self.db.execute("""UPDATE quarantine SET state='ISSUED',payload=NULL,approval=NULL,
                                 updated=CURRENT_TIMESTAMP WHERE inspection_id=?""",(rid,))
            audit(self.db,a['login'],'Выдана чистая копия' if cleaned else 'Выдан оригинал',rid)
        return dest
