"""Навигация в одном окне и обзор доступных проверок."""
import sys
import tkinter as tk
from tkinter import ttk
from datetime import datetime
import appearance

from policy import ACTIONS,MODES,ROLES,TYPES
from report_view import report_time,screen_scale,INK,TEAL,NAVY,MUTED,LINE,WHITE,BG,MOSCOW

ICONS={'Мои заявки':'\ue8f1','Заблокированные':'\ue72e','Обзор':'\ue80f','Новая проверка':'\ue721','Результаты':'\ue9d5','История проверок':'\ue81c',
       'Учётные записи':'\ue716','База данных':'\ue8f1',
       'Журнал':'\ue9f9','Профиль':'\ue77b'}
NAV='#132540'
HOVER='#203A61'
PICK='#284772'
BLUE='#2759BE'
ORANGE='#995209'
RED='#B52944'

def label(parent,text,size=12,color=INK,bold=False,bg=WHITE,**kw):
    return tk.Label(parent,text=text,fg=color,bg=bg,bd=0,highlightthickness=0,
                    font=('Segoe UI',size,'bold' if bold else 'normal'),**kw)

class Workspace:
    def shell(self,role):
        self.role=role
        self.pages={}
        self.nav={}
        self.current=None
        self.scale=scale=screen_scale(self.root)
        self.login=self.store.actor()['login']
        side=tk.Frame(self.body,bg=NAV,width=round(239*scale))
        side.pack(side='left',fill='y')
        side.pack_propagate(False)
        logo=tk.Frame(side,bg=NAV)
        logo.pack(fill='x',padx=18,pady=(20,18))
        crest=tk.Canvas(logo,width=round(37*scale),height=round(41*scale),bg=NAV,bd=0,highlightthickness=0)
        crest.pack(side='left')
        crest.create_polygon(*[v*scale for v in (18,1,34,7,33,23,29,30,18,39,7,30,3,23,2,7)],fill='#76E5CA')
        crest.create_line(*[v*scale for v in (10,18,16,24,27,12)],fill=NAV,width=3*scale,capstyle='round',joinstyle='round')
        label(logo,'МКИ-DLP 6.4',15,WHITE,True,NAV).pack(side='left',padx=9)
        bottom=tk.Frame(side,bg=NAV)
        bottom.pack(side='bottom',fill='x',padx=14,pady=(2,14))
        tk.Frame(bottom,height=1,bg='#31536A').pack(fill='x',pady=(0,8))
        person=tk.Button(bottom,command=lambda:self.open_page('Профиль'),text=self.login[:19]+('…' if len(self.login)>19 else ''),
                         font=('Segoe UI',12,'bold'),anchor='w',bg=NAV,fg=WHITE,bd=0,
                         activebackground=PICK,activeforeground=WHITE,cursor='hand2')
        person.pack(fill='x')
        label(bottom,ROLES[role],11,'#B3CBDA',bg=NAV).pack(anchor='w',padx=3,pady=(0,7))
        self.logout_button=ttk.Button(bottom,text='Выйти',style='Exit.TButton',command=self.logout)
        self.logout_button.pack(fill='x')
        self.side=tk.Frame(side,bg=NAV)
        self.side.pack(fill='both',expand=True)
        self.sidehead=label(self.side,'РАБОЧАЯ ОБЛАСТЬ' if role=='operator' else 'УПРАВЛЕНИЕ',10,'#8DB1C6',True,NAV)
        self.sidehead.pack(anchor='w',padx=19,pady=(0,6))
        self.side.bind('<Configure>',self.compact)
        main=tk.Frame(self.body,bg=BG)
        main.pack(fill='both',expand=True)
        header=tk.Frame(main,bg=WHITE)
        header.pack(fill='x')
        self.page_title=label(header,'',13,INK,True)
        self.page_title.pack(side='left',padx=20,pady=13)
        ttk.Button(header,text='Помощь  F1',style='Link.TButton',command=self.help_page).pack(side='right',padx=(4,14))
        self.root.bind('<F1>',lambda e:self.help_page())
        self.clock=label(header,'',11,MUTED)
        self.clock.pack(side='right',padx=16)
        def tick():
            self.clock.configure(text=datetime.now(MOSCOW).strftime('%d.%m.%Y    %H:%M   МСК'))
            self.clock_job=self.root.after(15000,tick)
        tick()
        tk.Frame(main,bg=LINE,height=1).pack(fill='x')
        self.book=ttk.Frame(main)
        self.book.pack(fill='both',expand=True)
        self.home=self.tab('Обзор')

    def help_page(self):
        from catalog_ui import detail
        if self.busy or self.root.grab_current():return
        help_text={
            'Обзор':'Счётчики относятся к текущей роли. Откройте список заявок для просмотра решений. Двойной щелчок по строке открывает отчёт оператора или события проверки для администратора.',
            'Новая проверка':'1. Вставьте текст через Ctrl+V или выберите файл.\n2. Жёлтым подсвечены защищённые фразы из справочника. Для остальных данных нажмите «Проверить».\n3. При 60 баллах и выше или при неполной проверке создаётся заявка. Галочка позволяет отправить на рассмотрение любой объект.',
            'Результаты':'Балл показывает тяжесть последствий раскрытия. Для сомнительных находок сверьте их расположение. Очищенную копию можно сохранить отдельно. При блокировке откройте заявку.',
            'История проверок':'Выберите строку и нажмите «Открыть отчёт». Чтобы очистить объект из истории, снова укажите тот же файл или введите тот же текст.',
            'Мои заявки':'Через «Заявка на текст» и «Заявка на файл» можно запросить решение даже при 0 баллов. После проверки нажмите «Открыть заявку». Когда администратор примет решение, откройте запись для получения разрешённой версии.',
            'Заблокированные':'Выберите заявку и нажмите «Открыть». Изучите отчёт, выберите действие и основание. После подтверждения оператор увидит результат. Для изменения действия сначала верните заявку на рассмотрение.',
            'База данных':'Выберите таблицу → «Назначение». Защищённые фразы ищутся по первому столбцу. Названия полей пароля помогают найти значение после подписи. Обычный справочник не участвует в анализе. Исходные пароли сюда добавлять нельзя.',
            'Учётные записи':'Для каждой роли создайте отдельную запись. Оператор проверяет данные. Администратор принимает решения и управляет справочниками. Собственный пароль меняется в профиле.',
            'Журнал':'Для просмотра истории одного объекта вставьте UUID проверки. Для перехода к решению выберите событие и нажмите «Открыть заявку».',
            'Профиль':'Здесь можно изменить свой пароль. Для входа под другой ролью выберите «Выйти».',
        }
        detail(self.root,self.current,help_text.get(self.current,'')+'\n\nПодробная инструкция находится в START.html в папке программы.')

    def compact(self,event):
        if not self.nav:return
        height=event.height
        n=len(self.nav)
        if height < 42*self.scale*n+38:
            self.sidehead.pack_forget()
        free=(height-(32 if self.sidehead.winfo_manager() else 0))/n
        for line,_,_,_,_ in self.nav.values():
            h=max(round(29*self.scale),min(round(48*self.scale),int(free)-3))
            if int(line.cget('height'))!=h:line.configure(height=h)

    def tab(self,title):
        panel=ttk.Frame(self.book,padding=0 if title=='Результаты' else (18,14))
        self.pages[title]=panel
        f=tk.Frame(self.side,height=round(46*self.scale),bg=NAV,cursor='hand2',takefocus=True)
        f.pack(fill='x',padx=9,pady=1)
        f.pack_propagate(False)
        mark=tk.Frame(f,bg=NAV,width=4)
        mark.pack(side='left',fill='y')
        icon=label(f,ICONS.get(title,'') if sys.platform=='win32' else '•',13,'#BBD4DF',bg=NAV)
        if sys.platform=='win32':icon.configure(font=('Segoe MDL2 Assets',13))
        icon.pack(side='left',padx=(10,9))
        text=label(f,title,12,'#DFEEF7',False,NAV)
        text.pack(side='left')
        def paint(hover=False):
            selected=self.current==title
            bg=PICK if selected else HOVER if hover else NAV
            mark.configure(bg='#54D5BB' if selected else bg)
            f.configure(bg=bg)
            icon.configure(bg=bg,fg='#75E8D0' if selected else '#BBD4DF')
            text.configure(bg=bg,fg=WHITE if selected else '#DFEEF7')
        self.nav[title]=(f,mark,icon,text,paint)
        for w in (f,mark,icon,text):
            w.bind('<Button-1>',lambda e:self.open_page(title))
            w.bind('<Enter>',lambda e:paint(True))
            w.bind('<Leave>',lambda e:paint())
        f.bind('<Return>',lambda e:self.open_page(title))
        f.bind('<FocusIn>',lambda e:paint(True))
        f.bind('<FocusOut>',lambda e:paint())
        return panel

    def open_page(self,title):
        if self.busy:return
        if self.current:self.pages[self.current].pack_forget()
        self.current=title
        self.pages[title].pack(fill='both',expand=True)
        for *_,paint in self.nav.values():paint()
        self.page_title.configure(text=ROLES[self.role]+'     /     '+title)
        if title=='Обзор':self.dashboard()
        elif title==getattr(self,'queue_name',None):self.inbox()
        elif title=='История проверок': self.refresh_history()
        elif title=='Журнал':self.refresh_journal()
        elif title=='База данных':self.catalog_view.reload()
        elif title=='Новая проверка' and self.source.get()=='text':self.input.focus_set()
        elif title=='Результаты' and self.report_panel.winfo_children() and getattr(self,'view',None):
            self.view.canvas.focus_set()

    def dashboard(self):
        for w in self.home.winfo_children():w.destroy()
        counts,rows=self.store.overview()
        overall,blocked,review,incomplete=counts
        operator=self.role=='operator'
        cases=self.cases.items()
        waiting=sum(r['state']=='WAIT' for r in cases)
        ready=sum(r['state'] in ('ALLOW','CLEAN') for r in cases)
        first_admin=not operator and not any(r['role']=='operator' for r in self.store.users())
        hero=tk.Frame(self.home,bg=WHITE,highlightbackground=LINE,highlightthickness=1,padx=19,pady=16)
        hero.pack(fill='x',pady=(0,14))
        if first_admin:
            heading='Начните с учётной записи'
            hint='Создайте оператора для проверки текста и файлов.'
            action='Создать оператора'
            command=self.create_operator
        elif operator:
            heading='Проверка данных'
            hint='Введите текст или выберите документ для анализа.'
            action='Новая проверка'
            command=lambda:self.open_page('Новая проверка')
        else:
            heading='Контроль заявок'
            hint='Открывайте заявки для просмотра и принятия решений.'
            action='Открыть заявки'
            command=lambda:self.show_queue('WAIT' if waiting else None)
        ttk.Button(hero,text=action,style='Primary.TButton',command=command).pack(side='right',padx=(10,0))
        label(hero,heading,18,INK,True).pack(anchor='w')
        label(hero,hint,11,MUTED,wraplength=435,justify='left').pack(anchor='w',pady=(4,0))
        cards=tk.Frame(self.home,bg=BG)
        cards.pack(fill='x',pady=(0,13))
        data=[('Всего проверок',overall,BLUE,'#E8EFFF'),
              ('На рассмотрении',waiting,ORANGE,'#FFF1D5'),
              ('Выдача разрешена',ready,TEAL,'#DDF6EF')]
        for idx,(title,count,fg,tint) in enumerate(data):
            cards.columnconfigure(idx,weight=1,uniform='cards')
            c=tk.Frame(cards,bg=WHITE,highlightthickness=1,highlightbackground=LINE)
            c.grid(row=0,column=idx,sticky='nsew',padx=(0,12 if idx<2 else 0))
            tk.Frame(c,bg=fg,height=3).pack(fill='x')
            label(c,title,11,MUTED,True).pack(anchor='w',padx=13,pady=(10,2))
            label(c,str(count),22,fg,True).pack(anchor='w',padx=13,pady=(0,9))
        if waiting or ready:
            badge=tk.Frame(self.home,bg='#E5EEFD',padx=12,pady=6)
            badge.pack(fill='x',pady=(0,14))
            ttk.Button(badge,text='Перейти  →',style='Soft.TButton',
                       command=lambda:self.show_queue('WAIT' if waiting and not (operator and ready) else None)).pack(side='right')
            caption='Решение принято. Откройте заявку для получения документа.' if operator and ready else (
                    'Ожидается решение администратора.' if operator else 'Есть заявки без решения.' if waiting else 'В заявках доступны решения о выдаче.')
            label(badge,caption,11,BLUE,True,'#E5EEFD',wraplength=530,justify='left').pack(side='left')
        label(self.home,'Последние проверки',14,INK,True,BG).pack(anchor='w',pady=(0,6))
        if not rows:
            blank=tk.Frame(self.home,bg=WHITE,padx=20,pady=20,highlightthickness=1,highlightbackground=LINE)
            blank.pack(fill='both',expand=True)
            label(blank,'Проверок пока нет',13,INK,True).pack(anchor='w')
            label(blank,'Результаты появятся после первой проверки.',11,MUTED).pack(anchor='w',pady=(3,14))
            if operator:
                ttk.Button(blank,text='Перейти к вводу текста',command=lambda:self.open_page('Новая проверка'),style='Soft.TButton').pack(anchor='w')
            else:
                ttk.Button(blank,text='Настроить поиск фраз',command=lambda:self.open_page('База данных'),style='Soft.TButton').pack(anchor='w')
            return
        from interface import table,refill
        grid=table(self.home,[('Дата и время · МСК',195),('Объект',200),('Балл',80),('Рекомендация',300)])
        def entries():
            for r in rows:
                d,t,*_=report_time(r['created_at'])
                yield r['id'],(d+'  '+t,r['name'],r['score'] if r['score'] is not None else '—',ACTIONS[r['action']])
        refill(grid,entries())
        if self.role=='operator':
            grid.bind('<Double-1>',lambda e:grid.selection() and self.show_report(self.store.report(grid.selection()[0])))
        else:
            def audit(event):
                if grid.selection():
                    self.j_filter.set('Все события')
                    self.search.set(grid.selection()[0])
                    self.open_page('Журнал')
            grid.bind('<Double-1>',audit)

    def create_operator(self):
        self.open_page('Учётные записи')
        self.account_dialog('add')

    def show_queue(self,code=None):
        from quarantine import STATES
        self.case_state.set(STATES[code] if code else 'Все состояния')
        self.case_kind.set('Все объекты')
        self.case_query.set('')
        self.open_page(self.queue_name)

    def profile_page(self):
        page=self.tab('Профиль')
        appearance.section(page,'Моя учётная запись')
        box=tk.Frame(page,bg=WHITE,padx=18,pady=16)
        box.pack(fill='x')
        label(box,self.login,15,TEAL,True,wraplength=460).pack(anchor='w')
        label(box,ROLES[self.role],12,MUTED).pack(anchor='w')
        ttk.Button(box,text='Изменить пароль',command=self.password_dialog,style='Primary.TButton').pack(anchor='w',pady=(15,0))

