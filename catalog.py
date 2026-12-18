"""Администратор работает с таблицами через разрешённые операции SQLite."""
import json
import re
from contextlib import contextmanager
from policy import Rule

PURPOSE = {'phrase':'Защищённые фразы', 'reference': 'Справочник без поиска', 'password': 'Названия полей пароля'}
TYPES = {'TEXT':'Текст','INTEGER':'Целое число','REAL':'Дробное число'}
# Для просмотра системных таблиц берутся только явно перечисленные поля.
SYSTEM = {
    'templates': ('Названия полей пароля', 'code pattern type_id builtin created_at'),
    'data_types': ('Виды данных и баллы', 'code name severity'),
    'inspections': ('Проверки', 'id name created_at user_id status score action level encrypted sha256 reason version_id'),
    'findings': ('Найденные сведения', 'id type masked_value score inspection_id location evidence review confidence rule_code'),
    'quarantine': ('Карантин', 'inspection_id state kind storage updated decided_by comment'),
    'users': ('Учётные записи','id login role created_at last_login'),
    'audit_log': ('Действия пользователей','id time actor event object'),
    'user_tables': ('Структура своих таблиц','name purpose columns_json')
}

def identifier(s):
    if not isinstance(s,str) or not re.fullmatch(r'[^\W\d_][\w ]{0,39}',s) or s.strip()!=s or s.casefold().startswith('sqlite_'):
        raise ValueError('Название из 1–40 знаков должно начинаться с буквы. Допускаются буквы, цифры, пробелы и подчёркивания.')
    if s.casefold() in ('rowid','oid','id'):
        raise ValueError('Это имя зарезервировано.')
    return '"'+s+'"'

def ddl(name,cols,purpose):
    if purpose not in PURPOSE or not isinstance(cols,list) or not 1<=len(cols)<=6:
        raise ValueError('Выберите назначение и задайте от 1 до 6 столбцов.')
    seen=set()
    fields=['"id" INTEGER PRIMARY KEY']
    for col in cols:
        if not isinstance(col,(list,tuple)) or len(col)!=2 or col[1] not in TYPES:
            raise ValueError('Недопустимый тип столбца.')
        label,kind=col
        field=identifier(label)
        if label.casefold() in seen:raise ValueError('Названия столбцов должны различаться.')
        seen.add(label.casefold())
        fields.append(field+' '+kind)
    if purpose!='reference' and cols[0][1]!='TEXT':raise ValueError('Для поиска нужен первый столбец типа «Текст».')
    return 'CREATE TABLE '+identifier(name)+' ('+', '.join(fields)+')'

def specs(db):
    result={}
    reserved={s.casefold() for s in SYSTEM}
    for name,purpose,columns in db.execute('SELECT name,purpose,columns_json FROM user_tables ORDER BY rowid'):
        cols=json.loads(columns)
        ddl(name,cols,purpose)
        if name.casefold() in reserved:raise ValueError('Название таблицы уже используется.')
        reserved.add(name.casefold())
        result[name]=(purpose,cols)
    return result

def definitions_for(db,ref):
    # Реконструкция схемы по метаданным. SQL из загруженной базы не исполняется.
    for name,(purpose,cols) in specs(db).items():
        ref.execute(ddl(name,cols,purpose))

def custom_rules(db):
    for name,(purpose,cols) in specs(db).items():
        if purpose!='password':continue
        sql='SELECT id,'+identifier(cols[0][0])+' FROM '+identifier(name)+' ORDER BY id LIMIT 101'
        for key,text in db.execute(sql):
            if not isinstance(text,str) or not 3<=len(text)<=100 or not any(c.isalpha() for c in text):
                raise ValueError('Укажите название поля пароля длиной 3–100 знаков, содержащее буквы.')
            yield Rule('table_'+name+'_'+str(key),text)

def protected_phrases(db):
    from phrases import canonical
    for name,(purpose,cols) in specs(db).items():
        if purpose!='phrase':continue
        for row in db.execute('SELECT '+identifier(cols[0][0])+' FROM '+identifier(name)+' ORDER BY id LIMIT 251'):
            if not isinstance(row[0],str):raise ValueError('В первом столбце таблицы «'+name+'» есть пустая строка.')
            yield canonical(row[0])

def value(text,kind):
    text=str(text).strip()
    if not text:return None
    if len(text)>300:raise ValueError('В ячейке допускается до 300 знаков.')
    if kind=='INTEGER':
        if not re.fullmatch(r'[+-]?\d+',text) or not -(2**63)<=int(text)<2**63:
            raise ValueError('Ожидается целое число в диапазоне SQLite.')
        return int(text)
    if kind=='REAL':
        if not re.fullmatch(r'[+-]?\d+(?:[.,]\d+)?',text):raise ValueError('Ожидается число, например 12,5.')
        return float(text.replace(',','.'))
    return text

class Catalog:
    def __init__(self,store):
        self.store=store

    @property
    def db(self):
        self.store.actor('admin')
        return self.store.db

    def tables(self):
        return specs(self.db)

    def spec(self,name):
        tables=self.tables()
        if name not in tables:raise ValueError('Для изменения выберите свою таблицу.')
        return tables[name]

    def rows(self,name,offset=0,limit=100,query=''):
        db=self.db
        if not (0<=offset and 1<=limit<=100):raise ValueError('Недопустимая страница.')
        if name in SYSTEM:
            columns=SYSTEM[name][1].split()
            table='"'+name+'"'
        else:
            columns=['id']+[c[0] for c in self.spec(name)[1]]
            table=identifier(name)
        fields=['"'+s+'"' for s in columns]
        args=()
        clause=' FROM '+table
        if query.strip():
            db.create_function('fold_text',1,lambda text:'' if text is None else str(text).casefold())
            clause+=' WHERE '+' OR '.join('instr(fold_text('+f+'),?)>0' for f in fields)
            args=(query.strip().casefold(),)*len(fields)
        total=db.execute('SELECT count(*)'+clause,args).fetchone()[0]
        rows=db.execute('SELECT '+','.join(fields)+clause+' ORDER BY rowid DESC LIMIT ? OFFSET ?',args+(limit,offset)).fetchall()
        return columns,total,rows

    @contextmanager
    def change(self,event,obj):
        from database import write,audit,get_policy
        db=self.db
        with write(db):
            actor=self.store.actor('admin')['login']
            yield db
            get_policy(db)
            audit(db,actor,event,obj)

    def check_name(self,name):
        identifier(name)
        if name.casefold() in {t.casefold() for t in [*SYSTEM,*self.tables()]}:
            raise ValueError('Такое название уже занято.')

    def create(self,name,purpose,columns):
        with self.change('Создание таблицы',name) as db:
            self.check_name(name)
            db.execute(ddl(name,columns,purpose))
            db.execute('INSERT INTO user_tables VALUES(?,?,?)',(name,purpose,json.dumps(columns,ensure_ascii=False)))

    def set_purpose(self,name,purpose):
        with self.change('Назначение таблицы · '+PURPOSE.get(purpose,'?'),name) as db:
            _,cols=self.spec(name)
            ddl(name,cols,purpose)
            db.execute('UPDATE user_tables SET purpose=? WHERE name=?',(purpose,name))

    def rename(self,name,new):
        with self.change('Переименование таблицы',name+' → '+new) as db:
            self.spec(name)
            self.check_name(new)
            db.execute('ALTER TABLE '+identifier(name)+' RENAME TO '+identifier(new))
            db.execute('UPDATE user_tables SET name=? WHERE name=?',(new,name))

    def column(self,name,label,kind='TEXT',old=None):
        with self.change('Переименование столбца' if old else 'Добавление столбца',name+' · '+label) as db:
            purpose,cols=self.spec(name)
            if old is None:
                cols.append([label,kind])
                ddl(name,cols,purpose)
                command=' ADD COLUMN '+identifier(label)+' '+kind
            else:
                col=next((x for x in cols if x[0]==old),None)
                if col is None:raise ValueError('Столбец не найден.')
                col[0]=label
                ddl(name,cols,purpose)
                command=' RENAME COLUMN '+identifier(old)+' TO '+identifier(label)
            db.execute('ALTER TABLE '+identifier(name)+command)
            db.execute('UPDATE user_tables SET columns_json=? WHERE name=?',(json.dumps(cols,ensure_ascii=False),name))

    def save(self,name,values,key=None):
        with self.change('Добавление строки' if key is None else 'Изменение строки',name) as db:
            purpose,cols=self.spec(name)
            if len(values)!=len(cols):raise ValueError('Структура таблицы изменилась.')
            args=[value(v,t) for v,(_,t) in zip(values,cols)]
            if args[0] is None:raise ValueError('Заполните первый столбец.')
            if purpose=='password':
                args[0]=' '.join(args[0].split())
                if key is None and db.execute('SELECT count(*) FROM '+identifier(name)).fetchone()[0]>=100:
                    raise ValueError('Достигнут предел размера справочника.')
            fields=[identifier(c[0]) for c in cols]
            if key is None:
                db.execute('INSERT INTO '+identifier(name)+' ('+', '.join(fields)+') VALUES ('+','.join('?'*len(args))+')',args)
            else:
                sql='UPDATE '+identifier(name)+' SET '+','.join(f+'=?' for f in fields)+' WHERE id=?'
                if db.execute(sql,(*args,key)).rowcount!=1:raise ValueError('Строка не найдена.')

    def delete(self,name,key):
        with self.change('Удаление строки',name) as db:
            self.spec(name)
            if db.execute('DELETE FROM '+identifier(name)+' WHERE id=?',(key,)).rowcount!=1:
                raise ValueError('Строка не найдена.')

    def drop_empty(self,name):
        with self.change('Удаление пустой таблицы',name) as db:
            self.spec(name)
            if db.execute('SELECT 1 FROM '+identifier(name)+' LIMIT 1').fetchone():
                raise ValueError('Можно удалить только пустую таблицу.')
            db.execute('DROP TABLE '+identifier(name))
            db.execute('DELETE FROM user_tables WHERE name=?',(name,))
