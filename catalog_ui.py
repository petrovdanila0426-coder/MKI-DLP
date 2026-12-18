"""Просмотр и изменение SQLite в основном окне администратора."""
import tkinter as tk
from tkinter import ttk, messagebox
from catalog import SYSTEM, PURPOSE, TYPES
from report_view import report_time, WHITE, INK
from policy import ROLES, ACTIONS, STATUS, TYPES as DATA_TYPES, LEVELS
from quarantine import STATES

LABELS=dict(id='ID',name='Название',created_at='Дата и время · МСК',type_id='Назначение',code='Код',
    pattern='Название поля',builtin='Источник',severity='Балл',login='Логин',role='Роль',last_login='Последний вход · МСК',
    user_id='ID пользователя',status='Статус',score='Балл',level='Уровень',action='Рекомендация',
    encrypted='Шифрование',sha256='SHA-256',reason='Основание',version_id='Версия правил',inspection_id='UUID проверки',
    type='Тип данных',masked_value='Значение с маской',location='Положение',evidence='Признаки',review='Для сверки',
    confidence='Сила признаков',rule_code='Код правила',state='Решение',kind='Объект',storage='Хранение',updated='Изменено · МСК',
    decided_by='ID администратора',comment='Основание',time='Дата и время · МСК',actor='Пользователь',event='Действие',
    object='Объект',purpose='Назначение',columns_json='Столбцы и типы')
LOOKUP={'role':ROLES,'status':STATUS,'action':ACTIONS,'type':DATA_TYPES,'type_id':DATA_TYPES,'level':LEVELS,
        'state':STATES,'purpose':PURPOSE,'builtin':{1:'Встроенное',0:'Своё'},'kind':{'TEXT':'Текст','FILE':'Файл'},
        'encrypted':{1:'Да',0:'Нет'},'review':{1:'Да',0:'Нет'},
        'storage':{'INPUT':'Введённый текст','COPY':'Копия','MOVING':'Идёт перенос','MOVED':'Перемещён'}}

def display(name,key,v):
    if v is None:return '—'
    if name not in SYSTEM:return str(v)
    if key in ('created_at','last_login','time','updated'):
        day,t,*_=report_time(v)
        return day+'  '+t
    return str(LOOKUP.get(key,{}).get(v,v))

def popup(parent,title,actions):
    from interface import button
    menu=tk.Menu(parent,tearoff=False,font=('Segoe UI',11))
    for label,command in actions:
        menu.add_command(label=label,command=command)
    def show():
        try:menu.tk_popup(b.winfo_rootx(),b.winfo_rooty()+b.winfo_height())
        finally:menu.grab_release()
    b=button(parent,title+' ▾',show)
    return b

def detail(root,title,text):
    from interface import button
    frame=tk.Frame(root,bg=WHITE,highlightthickness=1,highlightbackground='#B7C9D6',padx=16,pady=14)
    frame.place(relx=.5,rely=.5,anchor='center',relwidth=.74,relheight=.68)
    frame.lift()
    tk.Label(frame,text=title,bg=WHITE,fg=INK,font=('Segoe UI',15,'bold'),anchor='w').pack(fill='x',pady=(0,10))
    actions=ttk.Frame(frame,style='Panel.TFrame')
    actions.pack(side='bottom',fill='x',pady=(10,0))
    button(actions,'Закрыть',frame.destroy,True)
    content=tk.Text(frame,bg='#F2F6FA',fg=INK,relief='flat',wrap='word',font=('Segoe UI',12),spacing3=5,padx=10,pady=8)
    scroll=ttk.Scrollbar(frame,command=content.yview)
    content.configure(yscrollcommand=scroll.set)
    scroll.pack(side='right',fill='y')
    content.pack(fill='both',expand=True)
    content.insert('1.0',text)
    content.configure(state='disabled')
    content.bind('<Escape>',lambda e:frame.destroy())
    content.focus_set()
    frame.grab_set()

class CatalogView:
    def __init__(self,app):
        from interface import button,bar
        self.app=app
        self.api=app.store.catalog
        self.name='templates'
        self.offset=0
        self.page=app.tab('База данных')
        self.root=app.root
        top=bar(self.page)
        ttk.Label(top,text='Таблицы SQLite',style='Title.TLabel').pack(side='left',padx=(0,15))
        button(top,'Создать таблицу',self.create,True)
        popup(top,'База', [('Путь к файлу SQLite',self.path),('Создать резервную копию',app.backup),
                          ('Восстановить из копии',app.restore)])
        self.choice=tk.StringVar(master=self.root)
        self.pick=ttk.Combobox(self.page,textvariable=self.choice,state='readonly',width=22)
        self.pick.pack(fill='x',pady=(4,6))
        self.pick.bind('<<ComboboxSelected>>',lambda e:self.choose(self.names[self.choice.get()]))
        self.hint=ttk.Label(self.page,style='Hint.TLabel',wraplength=690)
        self.hint.pack(fill='x',pady=3)
        self.hint.bind('<Configure>',lambda e:self.hint.configure(wraplength=max(180,e.width-4)))
        self.commands=bar(self.page)
        self.holder=ttk.Frame(self.page)
        self.holder.pack(fill='both',expand=True)
        line=bar(self.page)
        self.search=tk.StringVar(master=self.root)
        entry=ttk.Entry(line,textvariable=self.search,width=16)
        entry.pack(side='left',padx=(0,6))
        entry.bind('<Return>',lambda e:self.find())
        button(line,'Найти',self.find)
        button(line,'Сбросить',lambda:self.choose(self.name))
        self.prev=button(line,'‹',lambda:self.page_by(-100))
        self.next=button(line,'›',lambda:self.page_by(100))
        self.counter=ttk.Label(line,style='Hint.TLabel')
        self.counter.pack(side='left',padx=3)
        self.reload()

    def path(self):
        detail(self.root,'Рабочая база SQLite',str(self.app.store.path)+'\n\nПуть можно выделить и скопировать. Для просмотра в SQLiteStudio создайте резервную копию и откройте её через «Добавить базу данных». Для изменения данных используйте встроенный редактор МКИ.')

    def choose(self,name):
        self.name=name
        self.search.set('')
        self.find()

    def find(self):
        self.offset=0
        self.reload()

    def page_by(self,n):
        self.offset=max(0,self.offset+n)
        self.reload()

    def reload(self):
        from interface import button,table,refill
        custom=self.api.tables()
        self.names={title+'  ·  '+key:key for key,(title,_) in SYSTEM.items()}
        self.names.update({'Моя таблица  ·  '+key:key for key in custom})
        if self.name not in self.names.values():self.name='templates'
        self.pick.configure(values=list(self.names))
        self.choice.set(next(label for label,name in self.names.items() if name==self.name))
        for panel in [self.commands,self.holder]:
            for w in panel.winfo_children():w.destroy()
        own=self.name in custom
        if own:
            purpose,cols=custom[self.name]
            hint=('Первый столбец задаёт подписи для поиска паролей. Остальные столбцы служат для заметок.' if purpose=='password'
                  else 'Защищённые фразы · первый столбец. Совпадение даёт 60 баллов и создаёт заявку. Фразы хранятся открыто в SQLite.' if purpose=='phrase'
                  else 'Поиск выключен. Для поиска записей первого столбца выберите «Назначение» → «Защищённые фразы».')
        elif self.name=='templates':
            hint='Добавляйте подписи вроде «Код сейфа». По ним МКИ находит пароли в тексте и таблицах. Сами пароли здесь не хранятся.'
        else:
            hint={'users':'Изменение ролей и сброс паролей доступны в разделе «Учётные записи».',
                  'quarantine':'Для просмотра документа и принятия решения откройте «Заблокированные».',
                  'audit_log':'Для поиска действий по имени файла или пользователю откройте «Журнал».',
                  'inspections':'В колонке ID указан UUID проверки. Используйте его для поиска в журнале.',
                  'user_tables':'Здесь перечислены таблицы, созданные администратором.',
                  'data_types':'Здесь указаны базовые баллы тяжести раскрытия каждого вида данных.',
                  'findings':'Значения скрыты масками. UUID связывает находку с проверкой.'}[self.name]+' Только просмотр.'
        self.hint.configure(text=hint)
        if own:
            button(self.commands,'Назначение',self.purpose)
        if own or self.name=='templates':
            button(self.commands,'Добавить строку',lambda:self.edit(True),True)
            button(self.commands,'Изменить',lambda:self.edit(False))
            button(self.commands,'Удалить',self.delete)
            if own:
                popup(self.commands,'Структура',[('Добавить столбец',self.add_column),
                     ('Переименовать столбец',self.rename_column),('Переименовать таблицу',self.rename),
                     ('Удалить пустую таблицу',self.drop)])
        if not own:button(self.commands,'Открыть',self.open)
        keys,count,rows=self.api.rows(self.name,self.offset,query=self.search.get())
        if self.offset and not rows:
            self.offset=max(0,(count-1)//100*100)
            keys,count,rows=self.api.rows(self.name,self.offset,query=self.search.get())
        self.rows={str(r[0]):r for r in rows}
        self.keys=keys
        self.labels=[(k if own and i else LABELS.get(k,k)) for i,k in enumerate(keys)]
        if self.name=='templates':
            self.keys=['pattern','builtin','created_at','code']
            self.labels=[LABELS[k] for k in self.keys]
        if self.name=='inspections':self.labels[0]='UUID проверки'
        if self.name=='quarantine':self.labels[0]='UUID проверки'
        widths=[max(155,min(340,len(k)*11+36)) for k in self.labels]
        for i,k in enumerate(self.keys):
            if k=='id' and self.name!='inspections':widths[i]=70
            elif k in ('pattern','name','inspection_id','id','code','comment','event','action') or own:widths[i]=240
        self.tree=table(self.holder,list(zip(self.labels,widths)),height=5)
        refill(self.tree,((key,[display(self.name,c,r[c]) for c in self.keys]) for key,r in self.rows.items()))
        self.tree.bind('<Double-1>',lambda e:self.open())
        self.tree.bind('<Return>',lambda e:self.open())
        self.prev.configure(state='normal' if self.offset else 'disabled')
        self.next.configure(state='normal' if self.offset+100<count else 'disabled')
        self.counter.configure(text=f'{self.offset+1}–{self.offset+len(rows)} из {count}' if count else 'Нет записей')

    def current(self):
        from interface import selected
        return self.rows[selected(self.tree)]

    def open(self):
        r=self.current()
        detail(self.root,self.choice.get(),'\n\n'.join(title+'  ·  '+key+'\n'+display(self.name,key,r[key])
               for key,title in zip(self.keys,self.labels)))

    def purpose(self):
        from interface import form_dialog
        current=self.api.spec(self.name)[0]
        def save(choice):
            key=next(k for k,v in PURPOSE.items() if v==choice)
            if current!=key:
                self.api.set_purpose(self.name,key)
            self.choose(self.name)
        form_dialog(self.root,'Как использовать первый столбец',[('Назначение',PURPOSE[current],list(PURPOSE.values()))],save)

    def create(self):
        from interface import form_dialog
        def save(name,purpose,label,kind):
            purpose=next(k for k,v in PURPOSE.items() if v==purpose)
            kind=next(k for k,v in TYPES.items() if v==kind)
            self.api.create(name.strip(),purpose,[[label.strip(),kind]])
            self.choose(name.strip())
        form_dialog(self.root,'Новая таблица SQLite',[
            ('Название таблицы','',None),('Назначение',PURPOSE['phrase'],list(PURPOSE.values())),
            ('Первый столбец','Название',None),('Тип данных','Текст',list(TYPES.values()))],save)

    def rename(self):
        from interface import form_dialog
        def save(name):
            self.api.rename(self.name,name.strip())
            self.choose(name.strip())
        form_dialog(self.root,'Переименование таблицы',[('Новое имя',self.name,None)],save)

    def add_column(self):
        from interface import form_dialog
        def save(name,kind):
            self.api.column(self.name,name.strip(),next(k for k,v in TYPES.items() if v==kind))
            self.reload()
        form_dialog(self.root,'Новый столбец',[('Название','',None),('Тип данных','Текст',list(TYPES.values()))],save)

    def rename_column(self):
        from interface import form_dialog
        cols=[c[0] for c in self.api.spec(self.name)[1]]
        def save(old,name):
            self.api.column(self.name,name.strip(),old=old)
            self.reload()
        form_dialog(self.root,'Переименование столбца',[('Столбец',cols[0],cols),('Новое имя','',None)],save)

    def drop(self):
        if messagebox.askyesno('Удаление таблицы','Удалить пустую таблицу «'+self.name+'»?',default='no',parent=self.root):
            self.api.drop_empty(self.name)
            self.choose('templates')

    def edit(self,add):
        from interface import form_dialog
        row=None if add else self.current()
        key=None if add else row[0]
        if self.name=='templates':
            if row and row['builtin']:raise ValueError('Встроенные подписи доступны только для просмотра.')
            fields=[('Подпись поля','' if add else row['pattern'],None)]
        else:
            cols=self.api.spec(self.name)[1]
            fields=[(n[:24]+('…' if len(n)>24 else '')+' · '+TYPES[t],'' if add or row[n] is None else str(row[n]),None) for n,t in cols]
        def save(*args):
            if self.name=='templates':self.app.store.edit_phrase(key,args[0])
            else:self.api.save(self.name,args,key)
            self.choose(self.name)
        form_dialog(self.root,'Новая строка' if add else 'Изменение строки',fields,save)

    def delete(self):
        row=self.current()
        if self.name=='templates' and row['builtin']:raise ValueError('Удаление встроенных подписей недоступно.')
        if messagebox.askyesno('Удаление строки','Удалить выбранную строку из таблицы «'+self.name+'»?',default='no',parent=self.root):
            if self.name=='templates':self.app.store.edit_phrase(row[0],None)
            else:self.api.delete(self.name,row[0])
            self.reload()
