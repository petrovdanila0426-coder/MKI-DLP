"""Локальная БД: учётные записи, справочники, отчёты и обслуживание."""
import hashlib
from dataclasses import asdict
from risk import DEFAULTS
import hmac
import json
import secrets
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from inspection import inspect
from catalog import Catalog, definitions_for, custom_rules, protected_phrases
from policy import TYPES, Policy, Rule, ROLES, initial

ROOT = Path(__file__).resolve().parent
DB_FILE = ROOT / 'data' / 'mki_dlp_v64.sqlite3'
SCHEMA = (ROOT / 'schema.sql').read_text(encoding='utf-8')
ITERATIONS = 600_000
APP_ID = 1296783687

def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)

def clock():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')

def connect(path):
    db = sqlite3.connect(path, timeout=8, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA trusted_schema=OFF')
    db.execute('PRAGMA secure_delete=ON')
    db.execute('PRAGMA synchronous=FULL')
    return db

@contextmanager
def write(db):
    db.execute('BEGIN IMMEDIATE')
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise

def audit(db, actor, event, obj):
    last = db.execute('SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1').fetchone()
    previous = last[0] if last else ''
    stamp = clock()
    digest = hashlib.sha256(encode([previous, stamp, actor, event, obj]).encode()).hexdigest()
    db.execute('INSERT INTO audit_log(time,actor,event,object,previous_hash,entry_hash) VALUES(?,?,?,?,?,?)',
               (stamp, actor, event, obj, previous, digest))

def verify_chain(db):
    previous = ''
    for r in db.execute('SELECT * FROM audit_log ORDER BY id'):
        value = encode([previous, r['time'], r['actor'], r['event'], r['object']])
        if r['previous_hash'] != previous or r['entry_hash'] != hashlib.sha256(value.encode()).hexdigest():
            raise ValueError(f"Нарушена цепочка журнала в записи {r['id']}.")
        previous = r['entry_hash']

def put_rule(db,rule,builtin=False):
    db.execute("INSERT INTO templates(code,type_id,pattern,builtin) VALUES (?,?,?,?)",(rule.code,'PASSWORD',rule.pattern,int(builtin)))

def get_policy(db):
    cfg=Policy()
    cfg.rules=[Rule(*tuple(row)) for row in db.execute('SELECT code,pattern FROM templates ORDER BY rowid')]
    cfg.rules.extend(custom_rules(db))
    cfg.phrases=list(protected_phrases(db))
    cfg.weights=dict(db.execute('SELECT code,severity FROM data_types'))
    cfg.validate()
    revision=hashlib.sha256(encode(asdict(cfg)).encode()).hexdigest()
    return revision,cfg

def snapshot(raw):
    obj=json.loads(raw)
    obj['rules']=[Rule(**r) for r in obj['rules']]
    from finance import WEIGHTS
    for code in ('PHRASE',*WEIGHTS):
        obj['weights'].setdefault(code,DEFAULTS[code])
    cfg=Policy(**obj)
    cfg.validate()
    return cfg

def validate_file(db, *, legacy=False, prior=False):
    if db.execute('PRAGMA application_id').fetchone()[0] != APP_ID or db.execute('PRAGMA user_version').fetchone()[0] != (62 if legacy else 63 if prior else 64):
        raise ValueError('Файл не является базой этой версии МКИ-DLP.')
    def definitions(conn):
        return [tuple(x) for x in conn.execute(
            "SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name")]
    with closing(sqlite3.connect(':memory:')) as reference:
        reference.executescript(SCHEMA.replace("'password','phrase'", "'password'") if legacy else SCHEMA)
        definitions_for(db,reference)
        if definitions(db) != definitions(reference):
            raise ValueError('Структура выбранной базы отличается от схемы приложения.')
    if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok' or db.execute('PRAGMA foreign_key_check').fetchone():
        raise ValueError('Нарушена целостность базы.')
    verify_chain(db)
    if not legacy and not prior:get_policy(db)[1].validate()

def passwd(value):
    if not value or len(value) > 512:
        raise ValueError('Введите пароль длиной от 1 до 512 символов.')
    salt = secrets.token_bytes(16)
    return salt, ITERATIONS, hashlib.pbkdf2_hmac('sha256', value.encode(), salt, ITERATIONS)

def login_name(value):
    value = value.strip().casefold()
    if not 1 <= len(value) <= 64 or any(not(c.isalnum() or c in '._-') for c in value):
        raise ValueError('В имени допустимы буквы, цифры и символы . _ - (до 64 знаков).')
    return value

def reference_result(db):
    version, cfg = get_policy(db)
    raw = b'4111 1111 1111 1111'
    r = inspect(raw, 'reference.txt', version, cfg)
    score = cfg.weights['PAN']
    expected = 'ALLOW' if cfg.mode=='MONITOR' or score<30 else 'BLOCK' if score>=60 else 'ALERT'
    if r['status'] != 'INSPECTED' or r['score'] != score or r['action'] != expected:
        raise ValueError('Оценка эталонного файла отличается от ожидаемой.')
    row = db.execute('SELECT id FROM inspections ORDER BY rowid DESC LIMIT 1').fetchone()
    if row:
        load_report(db, row[0])
    return version, r['score'], r['action']

def load_report(db, rid):
    row=db.execute("SELECT * FROM inspections WHERE id=?",(rid,)).fetchone()
    if not row:raise ValueError('Отчёт не найден.')
    r=dict(row)
    cfg=json.loads(r.pop('config'))
    r.update(groups=json.loads(r.pop('groups_json')),mode='CONTROL',thresholds={'min_length':cfg['min_length'],'entropy':cfg['entropy']},
             omissions=json.loads(r['omissions']),findings=[])
    for row in db.execute("SELECT * FROM findings WHERE inspection_id=? ORDER BY id",(rid,)):
        r['findings'].append(dict(type=row['type'],rule_id=row['rule_code'],masked_value=row['masked_value'],
            location=json.loads(row['location']),evidence=json.loads(row['evidence']),score=row['score'],
            confidence=row['confidence'],review=bool(row['review']),span_length=row['span_length']))
    return r

class Store:
    def __init__(self,path=DB_FILE):
        self.path=Path(path).resolve()
        self.path.parent.mkdir(parents=True,exist_ok=True)
        self.db=connect(self.path)
        self.uid=None
        self.catalog=Catalog(self)
        try:
            if not self.db.execute('SELECT 1 FROM sqlite_schema LIMIT 1').fetchone():
                self.db.executescript('BEGIN IMMEDIATE;\n'+SCHEMA)
                self.db.executemany('INSERT INTO data_types VALUES (?,?,?)',[(k,v,DEFAULTS[k]) for k,v in TYPES.items()])
                for rule in initial().rules:put_rule(self.db,rule,True)
                audit(self.db,'Система','Инициализация','МКИ-DLP 6.4')
                self.db.commit()
            if self.db.execute('PRAGMA application_id').fetchone()[0]!=APP_ID or self.db.execute('PRAGMA user_version').fetchone()[0]!=64:
                raise ValueError('Ожидается отдельная база МКИ-DLP 6.4.')
        except BaseException:
            self.db.rollback()
            self.db.close()
            raise

    def import62(self,source):
        """Перенос только при первом запуске. Исходная база открывается только для чтения."""
        source=Path(source).resolve()
        if not self.first_start() or self.uid is not None or source==self.path:
            raise PermissionError('Импорт доступен только при первом запуске в пустую базу.')
        with closing(sqlite3.connect(source.as_uri()+'?mode=ro',uri=True)) as old, closing(sqlite3.connect(':memory:',isolation_level=None)) as copy:
            old.execute('PRAGMA trusted_schema=OFF')
            old.backup(copy)
            copy.row_factory=sqlite3.Row
            copy.execute('PRAGMA trusted_schema=OFF')
            src_version=copy.execute('PRAGMA user_version').fetchone()[0]
            if src_version not in (62,63):
                raise ValueError('Выберите базу МКИ версии 6.2 или 6.3.')
            validate_file(copy,legacy=src_version==62,prior=src_version==63)
            if not copy.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
                raise ValueError('В исходной базе нет администратора.')
            with write(copy):
                if src_version==62:
                    records=copy.execute('SELECT * FROM user_tables ORDER BY rowid').fetchall()
                    copy.execute('DROP TABLE user_tables')
                    copy.execute(SCHEMA[SCHEMA.index('CREATE TABLE user_tables'):])
                    copy.executemany('INSERT INTO user_tables VALUES (?,?,?)',records)
                    copy.execute('INSERT INTO data_types VALUES (?,?,?)',('PHRASE',TYPES['PHRASE'],DEFAULTS['PHRASE']))
                from finance import WEIGHTS
                copy.executemany('INSERT INTO data_types VALUES (?,?,?)',
                                 [(k,TYPES[k],w) for k,w in WEIGHTS.items()])
                copy.execute('PRAGMA user_version=64')
                copy.execute("UPDATE quarantine SET state='WAIT',approval=NULL,decided_by=NULL,comment='',updated=CURRENT_TIMESTAMP WHERE state IN ('ALLOW','CLEAN')")
                audit(copy,'Система',f'Импорт из 6.{src_version%10}','Разрешения требуют нового решения')
            validate_file(copy)
            copy.backup(self.db)

    def close(self):
        self.db.close()

    def first_start(self):
        return self.db.execute('SELECT 1 FROM users LIMIT 1').fetchone() is None

    def actor(self, role=None):
        row = self.db.execute('SELECT id,login,role,created_at,last_login FROM users WHERE id=?', (self.uid,)).fetchone()
        if not row or (role and row['role'] != role):
            raise PermissionError('Выполните вход с необходимыми правами.')
        return row

    def create_user(self, login, password, role, *, first=False):
        name = login_name(login)
        if role not in ROLES:
            raise ValueError('Неизвестная роль.')
        with write(self.db):
            if first and self.first_start() and role == 'admin':
                actor = 'Первый запуск'
            else:
                actor = self.actor('admin')['login']
            if self.db.execute('SELECT 1 FROM users WHERE login=?', (name,)).fetchone():
                raise ValueError('Это имя уже занято.')
            self.db.execute('INSERT INTO users(login,role,salt,iterations,password_hash) VALUES(?,?,?,?,?)',
                            (name, role, *passwd(password)))
            audit(self.db, actor, 'Создание записи', name)

    def signin(self, login, password):
        self.uid = None
        row = self.db.execute('SELECT * FROM users WHERE login=?', (login.strip().casefold(),)).fetchone()
        ok = False
        if row and 0 < len(password) <= 512:
            actual = hashlib.pbkdf2_hmac('sha256', password.encode(), row['salt'], row['iterations'])
            ok = hmac.compare_digest(actual, row['password_hash'])
        with write(self.db):
            if ok:self.db.execute('UPDATE users SET last_login=CURRENT_TIMESTAMP WHERE id=?',(row['id'],))
            audit(self.db, row['login'] if row else 'Неизвестная запись', 'Вход' if ok else 'Отказ входа', 'Приложение')
        if not ok:
            raise ValueError('Неверные учётные данные.')
        self.uid = row['id']
        return row['role']

    def logout(self):
        if self.uid is not None:
            try:
                with write(self.db):
                    audit(self.db, self.actor()['login'], 'Выход', 'Приложение')
            finally:
                self.uid = None

    def users(self):
        self.actor('admin')
        return self.db.execute('SELECT id,login,role FROM users ORDER BY id').fetchall()

    def change_user(self,uid,role=None,password=None):
        with write(self.db):
            who=self.actor('admin')
            row=self.db.execute('SELECT login FROM users WHERE id=?',(uid,)).fetchone()
            if not row:raise ValueError('Запись не найдена.')
            if uid==who['id']:raise ValueError('Свой пароль можно изменить в профиле. У текущего администратора нельзя забрать роль.')
            if role is not None:
                if role not in ROLES:raise ValueError('Неизвестная роль.')
                self.db.execute('UPDATE users SET role=? WHERE id=?',(role,uid))
            if password is not None:
                self.db.execute('UPDATE users SET salt=?,iterations=?,password_hash=? WHERE id=?',(*passwd(password),uid))
            audit(self.db,who['login'],'Сброс пароля' if password is not None else 'Изменение роли',row[0])

    def change_password(self,old,new):
        with write(self.db):
            who=self.actor()
            r=self.db.execute('SELECT * FROM users WHERE id=?',(self.uid,)).fetchone()
            if not hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',old.encode(),r['salt'],r['iterations']),r['password_hash']):
                raise ValueError('Текущий пароль неверен.')
            self.db.execute('UPDATE users SET salt=?,iterations=?,password_hash=? WHERE id=?',(*passwd(new),self.uid))
            audit(self.db,who['login'],'Смена пароля','Профиль')

    def templates(self):
        self.actor('admin')
        return self.db.execute("SELECT * FROM templates ORDER BY builtin,pattern").fetchall()

    def edit_phrase(self,code,phrase):
        with write(self.db):
            who=self.actor('admin')
            if code:
                if self.db.execute('DELETE FROM templates WHERE code=? AND builtin=0',(code,)).rowcount!=1:
                    raise ValueError('Изменять можно только собственные фразы.')
            if phrase is not None:
                phrase=' '.join(phrase.split())
                if not 3<=len(phrase)<=100 or not any(c.isalpha() for c in phrase):
                    raise ValueError('Введите фразу длиной 3–100 знаков, содержащую буквы.')
                code=code or 'custom_'+secrets.token_hex(6)
                cfg=get_policy(self.db)[1]
                rule=Rule(code,phrase)
                cfg.rules.append(rule)
                cfg.validate()
                put_rule(self.db,rule)
            audit(self.db,who['login'],'Удаление поля пароля' if phrase is None else 'Сохранение поля пароля','Названия полей пароля')

    def policy(self):
        self.actor()
        return get_policy(self.db)

    def start_inspection(self):
        return self.actor('operator')['id'], *get_policy(self.db)

    def save(self, r, owner, *, quarantine=None):
        with write(self.db):
            actor = self.actor('operator')
            if actor['id'] != owner:
                raise PermissionError('Учётная запись изменилась.')
            revision,cfg=get_policy(self.db)
            if revision!=r['version_id']:
                raise ValueError('Справочник изменён. Повторите проверку.')
            self.db.execute("INSERT INTO inspections(id,user_id,name,sha256,status,encrypted,score,level,action,reason,version_id,engine,config,omissions,groups_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r['id'],owner,r['name'],r['sha256'],r['status'],r['encrypted'],r['score'],r['level'],r['action'],r['reason'],
                revision,r['engine'],encode(asdict(cfg)),encode(r['omissions']),encode(r['groups']),r.get('created_at') or clock()))
            self.db.executemany("INSERT INTO findings(inspection_id,type,rule_code,masked_value,location,evidence,score,confidence,review,span_length) VALUES(?,?,?,?,?,?,?,?,?,?)",
                [(r['id'],f['type'],f['rule_id'],f['masked_value'],encode(f['location']),encode(f['evidence']),f['score'],
                  f['confidence'],int(f['review']),f.get('span_length')) for f in r['findings']])
            audit(self.db, actor['login'], 'Проверка', r['id'])
            if quarantine is not None:
                kind,blob=quarantine
                self.db.execute("INSERT INTO quarantine(inspection_id,kind,state,storage,payload) VALUES(?,?,'WAIT',?,?)",
                                (r['id'],kind,'INPUT' if kind=='TEXT' else 'COPY',blob))
                audit(self.db, actor['login'], 'Передано администратору',r['id'])

    def overview(self):
        actor=self.actor()
        args=() if actor['role']=='admin' else (actor['id'],)
        where='' if not args else ' WHERE user_id=?'
        totals=self.db.execute('SELECT count(*),sum(action=\'BLOCK\'),sum(action=\'ALERT\'),sum(score IS NULL) FROM inspections'+where,args).fetchone()
        recent=self.db.execute('SELECT id,created_at,name,score,action FROM inspections'+where+' ORDER BY rowid DESC LIMIT 10',args).fetchall()
        return [v or 0 for v in totals],recent

    def history(self):
        uid = self.actor('operator')['id']
        return self.db.execute('SELECT id,created_at,name,status,score,action FROM inspections WHERE user_id=? ORDER BY rowid DESC', (uid,)).fetchall()

    def report(self, rid):
        uid = self.actor('operator')['id']
        if not self.db.execute('SELECT 1 FROM inspections WHERE user_id=? AND id=?', (uid, rid)).fetchone():
            raise PermissionError('Отчёт недоступен.')
        return load_report(self.db, rid)

    def policy_for_copy(self, rid):
        report = self.report(rid)  # проверяются роль и владелец отчёта
        return snapshot(self.db.execute('SELECT config FROM inspections WHERE id=?',(rid,)).fetchone()[0])

    def log_copy(self, rid, *, original=False):
        with write(self.db):
            self.report(rid)
            audit(self.db, self.actor('operator')['login'], 'Сохранение оригинала' if original else 'Создание очищенной копии', rid)

    def journal(self, search=''):
        self.actor('admin')
        return self.db.execute("""SELECT a.id,a.time,a.actor,a.event,a.object,i.name,i.action,i.score,
            u.login AS owner,q.inspection_id AS case_id,q.state,d.login AS reviewer
            FROM audit_log a LEFT JOIN inspections i ON i.id=a.object
            LEFT JOIN users u ON u.id=i.user_id LEFT JOIN quarantine q ON q.inspection_id=i.id
            LEFT JOIN users d ON d.id=q.decided_by
            WHERE instr(a.time||' '||a.actor||' '||a.event||' '||a.object||' '||coalesce(i.name,''),?)>0
            ORDER BY a.id DESC""", (search.strip(),)).fetchall()

    def check_journal(self):
        self.actor('admin')
        verify_chain(self.db)

    def self_test(self):
        actor = self.actor('admin')['login']
        try:
            validate_file(self.db)
            version, score, action = reference_result(self.db)
        except Exception:
            with write(self.db):
                audit(self.db, actor, 'Самотестирование', 'Ошибка')
            raise
        with write(self.db):
            audit(self.db, actor, 'Самотестирование', 'Успешно')
        return f'Эталонный файл: {score} баллов, {action}. База и журнал исправны.'

    def backup(self, destination):
        actor = self.actor('admin')['login']
        destination = Path(destination)
        with destination.open('xb'):
            pass
        try:
            with closing(connect(destination)) as copy:
                self.db.backup(copy)
                validate_file(copy)
            with write(self.db):
                audit(self.db, actor, 'Резервная копия', 'Создана')
        except BaseException:
            destination.unlink(missing_ok=True)
            raise

    def restore(self, source):
        actor = self.actor('admin')['login']
        source = Path(source).resolve()
        if source == self.path:
            raise ValueError('Выберите отдельный файл резервной копии.')
        before = self.path.with_name('before_restore_'+secrets.token_hex(6)+'.sqlite3')
        with closing(sqlite3.connect(source.as_uri()+'?mode=ro', uri=True)) as copy:
            copy.row_factory = sqlite3.Row
            copy.execute('PRAGMA trusted_schema=OFF')
            copy.execute('BEGIN')
            validate_file(copy)
            if not copy.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
                raise ValueError('В копии нет действующей записи администратора.')
            expected = reference_result(copy)
            self.backup(before)
            try:
                copy.backup(self.db)
                validate_file(self.db)
                if reference_result(self.db) != expected:
                    raise ValueError('Контроль результата после восстановления не пройден.')
                with write(self.db):
                    self.db.execute("UPDATE quarantine SET state='WAIT',approval=NULL,decided_by=NULL,comment='',updated=CURRENT_TIMESTAMP WHERE state IN ('ALLOW','CLEAN')")
                    audit(self.db, actor, 'Восстановление', 'Разрешения требуют повторной проверки')
            except BaseException:
                with closing(connect(before)) as safe:
                    safe.backup(self.db)
                raise
        self.uid = None
        return before
