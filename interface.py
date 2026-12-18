"""Оконное приложение. Вызовы Tk и запись в SQLite выполняются в главном потоке."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import appearance
from workspace_ui import Workspace
from case_ui import CaseUI
from catalog_ui import CatalogView
from journal_ui import Journal
from quarantine import blocked, ensure_name, fingerprint
from policy import TYPES
from redaction import build_clean, write_new, allowed, EXTENSIONS
from report_view import ReportWindow, report_time, screen_scale, INK, WHITE, LINE, TEAL
import json
import hashlib
import sys
import time
import sqlite3
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from inspection import inspect, read_file, MAX_INPUT
from policy import MODES, ROLES, ACTIONS, STATUS, Rule

def button(parent, text, callback, primary=False):
    style = 'Primary.TButton' if primary else 'TButton'
    widget = ttk.Button(parent, text=text, command=callback, style=style)
    widget.pack(side='left', padx=(0, 7), pady=4)
    return widget

def bar(parent, before=None):
    frame = ttk.Frame(parent)
    frame.pack(fill='x', pady=4, before=before)
    return frame

def table(parent, columns, height=8):
    frame = ttk.Frame(parent)
    frame.pack(fill='both', expand=True, pady=(4, 6))
    tree = ttk.Treeview(frame, show='headings', selectmode='browse', height=height,
                      columns=[str(i) for i in range(len(columns))])
    for i, (name, width) in enumerate(columns):
        tree.heading(str(i), text=name, anchor='w')
        size = round(width*screen_scale(parent))
        tree.column(str(i), width=size, minwidth=size, stretch=True)
    tree.tag_configure('alt', background='#F6F9FE')
    tree.tag_configure('wait',background='#FFF7E6',foreground='#784307')
    tree.tag_configure('allow',background='#EAF8F2',foreground='#09604E')
    tree.tag_configure('deny',background='#FEF0F1',foreground='#972740')
    y = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
    x = ttk.Scrollbar(frame, orient='horizontal', command=tree.xview)
    tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)
    tree.grid(row=0, column=0, sticky='nsew')
    y.grid(row=0, column=1, sticky='ns')
    x.grid(row=1, column=0, sticky='ew')
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    return tree

def selected(tree):
    ids = tree.selection()
    if not ids:
        raise ValueError('Сначала выберите строку таблицы.')
    return ids[0]

def refill(tree, rows):
    tree.delete(*tree.get_children())
    for i, (key, values) in enumerate(rows):
        tree.insert('', 'end', iid=str(key), values=values, tags=('alt',) if i % 2 else ())

def form_dialog(parent, title, fields, save):
    """Поля: (подпись, начальное значение, варианты | 'password' | None)."""
    win = tk.Frame(parent, bg=LINE, padx=2, pady=2)
    win.place(relx=.5,rely=.5,anchor='center')
    win.lift()
    ttk.Label(win,text=title,style='Title.TLabel',padding=(18,12)).pack(fill='x')
    box = ttk.Frame(win, padding=16)
    box.pack(fill='both', expand=True)
    variables = []
    first = None
    for i, (label, value, options) in enumerate(fields):
        ttk.Label(box, text=label).grid(row=i, column=0, sticky='w', padx=(0, 14), pady=5)
        v = tk.StringVar(win, value=value)
        variables.append(v)
        if isinstance(options, (list, tuple)):
            w = ttk.Combobox(box, textvariable=v, values=options, width=34, state='readonly')
        else:
            w = ttk.Entry(box, textvariable=v, width=37, show='•' if options == 'password' else '')
        w.grid(row=i, column=1, sticky='ew')
        if first is None:
            first = w
    def accept():
        try:
            save(*[v.get() for v in variables])
        except (ValueError, PermissionError, sqlite3.Error, OSError) as exc:
            messagebox.showerror(title, str(exc), parent=win)
            return
        win.destroy()
    actions = ttk.Frame(box)
    actions.grid(row=len(fields), columnspan=2, sticky='e', pady=(8, 0))
    button(actions, 'Сохранить', accept, primary=True)
    button(actions, 'Отмена', win.destroy)
    for child in box.winfo_children():
        child.bind('<Return>',lambda e:accept())
        child.bind('<Escape>',lambda e:win.destroy())
    first.focus_set()
    win.grab_set()
    return win

class Desktop(Journal,CaseUI,Workspace):
    def __init__(self, root, store):
        self.root = root
        self.store = store
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.busy = False
        root.title('МКИ-DLP 6.4 · Проверка и карантин документов')
        appearance.configure(root)
        self.root.report_callback_exception = self.on_error
        root.protocol('WM_DELETE_WINDOW', self.close)
        self.login_screen()

    def on_error(self, kind, error, trace):
        if isinstance(error, (ValueError, PermissionError, sqlite3.Error, OSError)):
            msg = str(error)
        else:
            msg = 'Операцию не удалось завершить. Проверьте базу и повторите действие.'
        messagebox.showerror('МКИ-DLP', msg, parent=self.root)

    def reset(self):
        if getattr(self,'highlight_job',None):
            self.root.after_cancel(self.highlight_job)
            self.highlight_job=None
        self.root.unbind('<F1>')
        self.root.unbind('<Control-Return>')
        self.phrase_preview=None
        if getattr(self,'clock_job',None):
            self.root.after_cancel(self.clock_job)
            self.clock_job=None
        self.view=None
        for widget in self.root.winfo_children():
            widget.destroy()
        self.body = ttk.Frame(self.root)
        self.body.pack(fill='both', expand=True)

    def close(self):
        if self.busy:
            messagebox.showinfo('Проверка', 'Дождитесь завершения операции.', parent=self.root)
            return
        self.pool.shutdown(wait=True)
        try:
            self.store.logout()
        finally:
            self.store.close()
            self.root.destroy()

    def login_screen(self):
        self.root.unbind('<Return>')
        self.reset()
        first = self.store.first_start()
        shell=tk.Frame(self.body,bg=WHITE,highlightbackground=LINE,highlightthickness=1)
        shell.place(relx=.5,rely=.5,anchor='center')
        tk.Frame(shell,bg='#2759BE',height=5).pack(fill='x')
        card = ttk.Frame(shell, style='Panel.TFrame', padding=(32, 18))
        card.pack(fill='both',expand=True)
        ttk.Label(card, text='МКИ-DLP    /    Контентная инспекция', style='Kicker.TLabel').pack(anchor='w')
        title = 'Создание администратора' if first else 'Вход в систему'
        ttk.Label(card, text=title, style='CardTitle.TLabel').pack(anchor='w', pady=(8, 14))

        if first:
            ttk.Label(card,text='Уже работали в 6.2 или 6.3? Выберите перенос данных внизу до создания новой записи.',style='Help.TLabel',wraplength=365).pack(anchor='w')

        def field(label, secret=False):
            ttk.Label(card, text=label, style='Field.TLabel').pack(anchor='w', pady=(7, 3))
            widget = ttk.Entry(card, width=34, font=('Segoe UI', 12), show='•' if secret else '')
            widget.pack(fill='x')
            return widget

        login = field('Имя пользователя')
        password = field('Пароль', True)
        confirm = field('Повтор пароля', True) if first else None
        def submit():
            if first:
                if password.get() != confirm.get():
                    raise ValueError('Пароли не совпадают.')
                self.store.create_user(login.get(), password.get(), 'admin', first=True)
                self.login_screen()
                messagebox.showinfo('Готово', 'Запись создана. Войдите под заданным именем.', parent=self.root)
            else:
                role = self.store.signin(login.get(), password.get())
                self.root.unbind('<Return>')
                self.workspace(role)
        self.root.bind('<Return>', lambda e:submit())
        ttk.Button(card, text='Создать администратора' if first else 'Войти', style='Primary.TButton',
                   command=submit).pack(fill='x', pady=(20, 1))
        if first:
            ttk.Button(card,text='Перенести данные из 6.2 или 6.3…',command=self.import62).pack(fill='x',pady=(6,0))
        login.focus_set()

    def import62(self):
        path=filedialog.askopenfilename(parent=self.root,title='Выберите базу МКИ 6.2, 6.3 или её резервную копию',filetypes=[('SQLite','*.sqlite3 *.db')])
        if not path:return
        if not messagebox.askyesno('Импорт из 6.2 или 6.3','Будут скопированы учётные записи, справочники, история и карантин. Для ранее разрешённых заявок потребуется новое решение. Старая база останется без изменений. Продолжить?',parent=self.root):return
        self.store.import62(path)
        self.login_screen()
        messagebox.showinfo('Данные перенесены','Войдите под прежним логином. Для поиска фраз откройте нужную таблицу в разделе «База данных» и нажмите «Назначение».',parent=self.root)

    def workspace(self, role):
        self.reset()
        self.shell(role)
        if role == 'operator':
            self.operator_tab()
            self.report_panel=self.tab('Результаты')
            ttk.Label(self.report_panel,text='Здесь появится отчёт после проверки',style='Title.TLabel').pack(pady=(45,15))
            ttk.Button(self.report_panel,text='Новая проверка',command=lambda:self.open_page('Новая проверка'),
                       style='Primary.TButton').pack()
            history = self.tab('История проверок')
            appearance.section(history, 'Сохранённые отчёты', 'Московское время (UTC+03:00). Двойной щелчок открывает отчёт.')
            self.history_tree = table(history, [('Дата и время · МСК', 195), ('Объект', 165), ('Статус', 204),
                                                ('Балл', 85), ('Рекомендация', 242)])
            self.history_tree.bind('<Double-1>', lambda e:self.open_history())
            actions = bar(history, self.history_tree.master)
            self.history_open=button(actions, 'Открыть отчёт', self.open_history, primary=True)
            button(actions, 'Обновить', self.refresh_history)
            self.history_search=tk.StringVar(master=self.root)
            search=ttk.Entry(actions,textvariable=self.history_search,width=16)
            search.pack(side='left',padx=(8,6),fill='x',expand=True)
            search.bind('<Return>',lambda e:self.refresh_history())
            button(actions,'Найти',self.refresh_history)
            button(actions,'Сбросить',self.reset_history)
            self.history_hint=ttk.Label(history,style='Hint.TLabel')
            self.history_hint.pack(before=self.history_tree.master,anchor='w',pady=3)
            self.refresh_history()
            self.setup_cases()
        else:
            self.setup_cases()
            self.accounts_tab()
            self.catalog_view=CatalogView(self)
            self.journal_tab()
        self.profile_page()
        self.open_page('Обзор')

    def logout(self):
        if self.busy:
            return
        self.store.logout()
        self.login_screen()

    def operator_tab(self):
        panel = self.tab('Новая проверка')
        appearance.section(panel, 'Что нужно проверить?', 'От 60 баллов или при неполной проверке объект автоматически попадает к администратору.')
        self.source = tk.StringVar(self.root, 'text')
        self.path = tk.StringVar(self.root)
        options = bar(panel)
        for value, title in [('text', 'Текст'), ('file', 'Файл')]:
            ttk.Radiobutton(options, text=title, variable=self.source, value=value,style='Source.TRadiobutton',
                            command=self.toggle_source).pack(side='left', padx=(0, 3))
        self.manual_request=tk.BooleanVar(master=self.root,value=False)
        self.request_check=ttk.Checkbutton(options,text='Направить администратору при любом результате',
            variable=self.manual_request,command=self.sync_request)
        self.request_check.pack(side='left',padx=(10,0))
        self.entry_frame = ttk.Frame(panel)
        self.entry_frame.pack(fill='both', expand=True)
        self.file_frame = ttk.Frame(panel)
        text_top = bar(self.entry_frame)
        ttk.Label(text_top, text='Введите или вставьте текст',style='Hint.TLabel').pack(side='left')
        self.paste_button = ttk.Button(text_top, text='Вставить  Ctrl+V', command=self.paste, style='Soft.TButton')
        self.paste_button.pack(side='right')
        self.copy_button = ttk.Button(text_top, text='Копировать текст', command=self.copy_input)
        self.copy_button.pack(side='right', padx=(4, 8))
        editor = ttk.Frame(self.entry_frame, style='Panel.TFrame')
        editor.pack(fill='both', expand=True, pady=5)
        self.input = tk.Text(editor, height=6, wrap='word', undo=False, font=('Segoe UI', 13),
                             foreground=INK, background=WHITE, padx=16, pady=14, relief='flat',
                             highlightthickness=1, highlightbackground=LINE, highlightcolor=TEAL,
                             insertbackground=TEAL, spacing3=4)
        scrollbar = ttk.Scrollbar(editor, command=self.input.yview)
        scrollbar.pack(side='right', fill='y')
        self.input.configure(yscrollcommand=scrollbar.set, exportselection=False)
        self.bind_editor()
        from phrases import PhraseIndex
        self.phrase_preview=PhraseIndex(self.store.policy()[1].phrases)
        self.highlight_job=None
        self.input.tag_configure('protected',background='#FFE5A1',foreground='#562D04')
        self.input.tag_raise('sel')
        self.input.edit_modified(False)
        self.input.bind('<<Modified>>',self.schedule_highlight)
        self.input.pack(fill='both', expand=True)
        chooser = ttk.Frame(self.file_frame, padding=24, style='Panel.TFrame')
        chooser.pack(fill='both', expand=True, pady=6)
        center = ttk.Frame(chooser, style='Panel.TFrame')
        center.place(relx=.5, rely=.5, anchor='center')
        ttk.Button(center, text='Выбрать файл…', style='Soft.TButton',command=self.choose_file).pack(pady=(0, 10))
        ttk.Label(center, text='TXT, CSV, DOCX, XLSX, PDF или ZIP  ·  до 50 МБ', style='Help.TLabel').pack()
        filename = ttk.Label(center, textvariable=self.path, style='Field.TLabel', justify='center', wraplength=560)
        filename.pack(pady=(12, 0))
        self.operator_actions=ttk.Frame(panel)
        self.operator_actions.pack(side='bottom',before=self.entry_frame,fill='x',pady=(6,0))
        self.run_button = button(self.operator_actions, 'Проверить', self.start, primary=True)
        self.progress = tk.StringVar(self.root, 'Выберите источник и нажмите «Проверить».')
        ttk.Label(self.operator_actions, textvariable=self.progress,style='Hint.TLabel',wraplength=430).pack(side='left', padx=10)
        self.root.bind('<Control-Return>',self.quick_check)

    def quick_check(self,event):
        if self.current=='Новая проверка' and not self.busy and not self.root.grab_current():
            self.start()
            return 'break'

    def sync_request(self):
        self.run_button.configure(text='Проверить и отправить' if self.manual_request.get() else 'Проверить')
        self.progress.set('Оригинал будет доступен администратору.' if self.manual_request.get() else '')

    def schedule_highlight(self,event):
        if event.widget is not self.input or not self.input.edit_modified():return
        self.input.edit_modified(False)
        if not self.phrase_preview or not self.phrase_preview.rx:return
        if self.highlight_job:self.root.after_cancel(self.highlight_job)
        self.highlight_job=self.root.after(220,self.highlight_phrases)

    def highlight_phrases(self):
        self.highlight_job=None
        self.input.tag_remove('protected','1.0','end')
        if self.busy or not self.phrase_preview:return
        text=self.input.get('1.0','end-1c')
        if len(text)>50000:
            self.progress.set('Для большого текста нажмите «Проверить».')
            return
        count=0
        for row,a,b in self.phrase_preview.preview(text):
            self.input.tag_add('protected',f'{row}.{a}',f'{row}.{b}')
            count+=1
            if count>=500:break
        if count:self.progress.set('Защищённые фразы выделены. Запустите проверку.')
        elif self.progress.get().startswith('Защищённые фразы'):self.progress.set('')

    def toggle_source(self):
        self.entry_frame.pack_forget()
        self.file_frame.pack_forget()
        frame = self.entry_frame if self.source.get() == 'text' else self.file_frame
        frame.pack(fill='both', expand=True)
        if self.source.get() == 'text':
            self.input.focus_set()

    def bind_editor(self):
        # Привязки действуют только в поле оператора. В других окнах Ctrl+V не перехватывается.
        self.edit_menu = tk.Menu(self.input, tearoff=False, font=('Segoe UI', 11))
        for title, action, shortcut in [
                ('Вставить', 'paste', 'Ctrl+V'), ('Копировать', 'copy', 'Ctrl+C'),
                ('Вырезать', 'cut', 'Ctrl+X'), ('Выделить всё', 'all', 'Ctrl+A')]:
            self.edit_menu.add_command(label=title, accelerator=shortcut,
                command=lambda a=action:self.editor_action(a))
        self.input.bind('<Button-3>', self.popup_editor)
        self.input.bind('<Control-KeyPress>', self.editor_key)
        self.input.bind('<Control-Return>', self.quick_check)
        self.input.bind('<Shift-Insert>', lambda e:self.editor_action('paste'))
        self.input.bind('<<Paste>>', lambda e:self.editor_action('paste'))

    def popup_editor(self, event):
        if self.busy:
            return 'break'
        self.input.focus_set()
        selected = bool(self.input.tag_ranges('sel'))
        if not selected:
            self.input.mark_set('insert', f'@{event.x},{event.y}')
        for i in (1, 2):
            self.edit_menu.entryconfigure(i, state='normal' if selected else 'disabled')
        try:
            self.edit_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.edit_menu.grab_release()
        return 'break'

    def editor_key(self, event):
        # Windows сообщает виртуальный код клавиши независимо от языка ввода.
        if event.state & (0x8 | 0x20000):
            return None  # Alt/AltGr
        action = None
        if sys.platform == 'win32':
            action = {86:'paste', 67:'copy', 88:'cut', 65:'all', 45:'copy'}.get(event.keycode)
        if action is None:
            action = {'v':'paste','c':'copy','x':'cut','a':'all',
                      'cyrillic_em':'paste','cyrillic_es':'copy',
                      'cyrillic_che':'cut','cyrillic_ef':'all',
                      'м':'paste','с':'copy','ч':'cut','ф':'all'}.get(event.keysym.lower())
        if action:
            return self.editor_action(action)
        return None

    def editor_action(self, action):
        # Останавливаем стандартную обработку Text, иначе вставка может выполниться дважды.
        if self.busy:
            return 'break'
        try:
            if action == 'paste':
                self.paste()
            elif action == 'all':
                self.input.tag_add('sel','1.0','end-1c')
                self.input.mark_set('insert','end-1c')
            elif action in ('copy','cut') and self.input.tag_ranges('sel'):
                self.copy_input()
                if action == 'cut':
                    self.input.delete('sel.first','sel.last')
                    self.progress.set('Выделение вырезано')
        except (ValueError, tk.TclError) as err:
            self.progress.set(str(err) if isinstance(err, ValueError) else 'Не удалось изменить текст.')
        return 'break'

    def copy_input(self):
        selected = self.input.tag_ranges('sel')
        value = self.input.get('sel.first', 'sel.last') if selected else self.input.get('1.0', 'end-1c')
        if not value:
            self.input.focus_set()
            self.progress.set('Поле ввода пусто')
            return
        self.copy_text(value)
        if not self.busy:
            self.progress.set('Выделение скопировано' if selected else 'Текст скопирован')

    def copy_text(self, value):
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(value)
        except tk.TclError:
            raise ValueError('Не удалось скопировать текст в буфер обмена Windows.') from None

    def paste(self):
        if self.busy:
            return
        self.input.focus_set()
        # Другой процесс может кратковременно удерживать буфер обмена Windows.
        for attempt in range(3):
            try:
                text = self.root.clipboard_get()
                break
            except tk.TclError:
                if attempt == 2:
                    self.progress.set('Текст недоступен. Скопируйте его ещё раз и нажмите «Вставить».')
                    return
                time.sleep(0.03)
        if not text:
            self.progress.set('Буфер обмена пуст. Сначала скопируйте текст.')
            return
        text = text.replace('\r\n','\n').replace('\r','\n')
        if len(text) > MAX_INPUT or len(text.encode('utf-8')) > MAX_INPUT:
            self.progress.set('Размер вставляемого текста превышает 50 МБ.')
            return
        if self.input.tag_ranges('sel'):
            self.input.mark_set('insert', 'sel.first')
            self.input.delete('sel.first', 'sel.last')
        self.input.insert('insert', text)
        self.input.see('insert')
        self.progress.set(f'Вставлено символов · {len(text)}')

    def choose_file(self):
        if self.busy:return
        name = filedialog.askopenfilename(parent=self.root, title='Файл для проверки', filetypes=[
            ('Проверяемые документы', '*.txt *.csv *.docx *.xlsx *.pdf *.zip')])
        if name:
            self.path.set(name)

    def start(self):
        if self.busy:
            return
        plain = self.source.get() == 'text'
        if plain:
            text = self.input.get('1.0', 'end-1c')
            if not text.strip():
                raise ValueError('Введите или вставьте текст.')
            if len(text) > MAX_INPUT:
                raise ValueError('Размер превышает 50 МБ.')
            data = text.encode('utf-8')
            if len(data) > MAX_INPUT:
                raise ValueError('Размер превышает 50 МБ.')
            name = 'Введённый текст'
        else:
            if not self.path.get():
                raise ValueError('Выберите файл.')
            path = Path(self.path.get())
            name = path.name
            ensure_name(name)
        request=self.manual_request.get()
        if request and not messagebox.askyesno('Новая заявка','Направить объект администратору для просмотра и решения даже при отсутствии совпадений? После отправки текст будет убран из редактора. Исходный файл останется на диске.',default='no',parent=self.root):return
        owner, version, cfg = self.store.start_inspection()
        def process():
            identity=None
            if plain:
                raw=data
            else:
                try:identity=fingerprint(path)
                except (ValueError,OSError):pass
                raw=read_file(path)
            return inspect(raw,name,version,cfg,plain=plain),raw,identity
        self.busy=True
        self.input.configure(state='disabled')
        self.paste_button.state(['disabled'])
        self.request_check.state(['disabled'])
        self.progress.set('Выполняется проверка…')
        self.run_button.state(['disabled'])
        self.logout_button.state(['disabled'])
        future=self.pool.submit(process)
        def finish():
            if not future.done():
                self.root.after(70,finish)
                return
            self.busy=False
            self.input.configure(state='normal')
            self.paste_button.state(['!disabled'])
            self.request_check.state(['!disabled'])
            self.run_button.state(['!disabled'])
            self.logout_button.state(['!disabled'])
            self.progress.set('Проверка не завершена')
            report,raw,identity=future.result()
            held=self.cases.submit(report,owner,raw,plain,request=request)
            self.manual_request.set(False)
            self.sync_request()
            rid=report['id']
            if held:
                if plain:
                    self.input.delete('1.0','end')
                    self.input.edit_reset()
                else:
                    self.path.set('')
                    if (not request and identity and report['status']=='INSPECTED' and
                        not path.resolve().is_relative_to(Path(__file__).resolve().parent)):
                        confirm=messagebox.askyesno('Файл в карантине',
                            f'Проверенная копия передана администратору.\n\n{path}\n\n'
                            'Переместить исходный файл в карантин? При выборе «Да» он исчезнет из исходной папки. '
                            'Получить его обратно можно будет после разрешения администратора. '
                            'При выборе «Нет» файл останется на диске. Решение внутри МКИ требуется в обоих случаях.',
                            default='no',parent=self.root)
                        if confirm:
                            try:self.cases.move(rid,path,identity,confirmed=True)
                            except (OSError,ValueError,sqlite3.Error) as e:
                                messagebox.showwarning('Проверьте исходную папку',str(e),parent=self.root)
            self.reset_history()
            if held:
                self.case_state.set('Все состояния')
                self.case_kind.set('Все объекты')
                self.case_query.set('')
            self.progress.set('Передано администратору' if held else 'Отчёт сохранён')
            self.show_report(self.store.report(rid), None if plain or held else path)
        self.root.after(60,finish)

    def reset_history(self):
        self.history_search.set('')
        self.refresh_history()

    def refresh_history(self):
        rows = []
        for row in self.store.history():
            day, time, _, _ = report_time(row['created_at'])
            risk = '—' if row['score'] is None else str(row['score']) + '/100'
            values=(f'{day}  {time}',row['name'],STATUS[row['status']],risk,ACTIONS[row['action']])
            if self.history_search.get().strip().casefold() in (' '.join(values)+' '+row['id']).casefold():
                rows.append((row['id'],values))
        refill(self.history_tree, rows)
        self.history_open.configure(state='normal' if rows else 'disabled')
        if rows:
            self.history_tree.selection_set(rows[0][0])
            self.history_tree.focus(rows[0][0])
        self.history_hint.configure(text=(f'Отчётов · {len(rows)}     Поиск по имени, дате, рекомендации или UUID.' if rows else 'По запросу ничего не найдено.' if self.history_search.get() else 'История пока пуста. Начните с раздела «Новая проверка».'))

    def open_history(self):
        if self.history_tree.selection():self.show_report(self.store.report(selected(self.history_tree)))

    def show_report(self, report, source_path=None):
        def clean(window):
            self.save_clean(window, report, source_path)
        for child in self.report_panel.winfo_children():
            child.destroy()
        self.report_actions(report,source_path)
        self.view=ReportWindow(self.report_panel,report,report.get('thresholds'),self.copy_text,None if blocked(report) else clean)
        self.open_page('Результаты')
        return self.view

    def save_clean(self, window, report, source_path):
        if self.busy:
            raise ValueError('Дождитесь завершения предыдущей операции.')
        if blocked(self.store.report(report['id'])):
            raise PermissionError('Для получения очищенной копии откройте заявку.')
        allowed(report)
        plain = report['name'] == 'Введённый текст'
        if plain:
            raw = self.input.get('1.0','end-1c').encode('utf-8')
            if hashlib.sha256(raw).hexdigest() != report['sha256']:
                raise ValueError('Вставьте исходный текст на вкладке «Новая проверка» или проверьте его заново. Исходный текст в базе не хранится.')
        else:
            if Path(report['name']).suffix.lower() not in EXTENSIONS:
                raise ValueError('Для создания копии требуется файл TXT, CSV, DOCX, XLSX, PDF или ZIP.')
            if not source_path or not source_path.is_file():
                picked = filedialog.askopenfilename(parent=window, title='Выберите оригинал для сверки с отчётом')
                if not picked:
                    return
                source_path = Path(picked)
        note = ('Найденные фрагменты будут заменены на ████. Оригинал сохранится. '
                'Копия пройдёт повторную проверку по правилам этого отчёта. '
                'Данные, которые правила не распознали, могут остаться.')
        if not plain and Path(report['name']).suffix.lower() not in ('.txt','.csv'):
            note += ('\n\nКопия создаётся из извлечённого текста с упрощённым оформлением. '
                     'Рисунки, вложения Office, комментарии, колонтитулы и формулы не переносятся. '
                     'Скрытые листы, строки и столбцы Excel исключаются, видимые значения переносятся как текст. Листы и файлы внутри ZIP получают новые имена.')
        if not messagebox.askokcancel('Очищенная копия',note,parent=window):
            return
        folder = filedialog.askdirectory(parent=window, title='Папка для новой копии', mustexist=True,
                                         initialdir=str(Path.home() if plain else source_path.parent))
        if not folder:
            return
        cfg = self.store.policy_for_copy(report['id'])
        def prepare():
            return build_clean(raw if plain else read_file(source_path),report,cfg,plain=plain)
        self.busy = True
        self.logout_button.state(['disabled'])
        self.run_button.state(['disabled'])
        self.progress.set('Создание и проверка копии…')
        window.configure(cursor='watch')
        future = self.pool.submit(prepare)

        def finish():
            if not future.done():
                self.root.after(70,finish)
                return
            self.busy = False
            self.logout_button.state(['!disabled'])
            self.run_button.state(['!disabled'])
            self.progress.set('')
            parent = window if window.winfo_exists() else self.root
            parent.configure(cursor='')
            try:
                result = future.result()
                self.store.report(report['id'])
                dest = write_new(folder,report['name'],result,plain=plain)
            except (ValueError,OSError) as exc:
                messagebox.showerror('Очищенная копия',str(exc),parent=parent)
                return
            try:
                self.store.log_copy(report['id'])
            except (sqlite3.Error,PermissionError,ValueError):
                messagebox.showwarning('Копия создана',f'{dest}\nЗапись в журнал не удалась.',parent=parent)
                return
            self.progress.set('Очищенная копия сохранена')
            messagebox.showinfo('Очищенная копия',
                                f'{dest}\n\nПовторная проверка не выявила совпадений. '
                                'Перед использованием просмотрите файл.',parent=parent)
        self.root.after(60,finish)

    def accounts_tab(self):
        panel = self.tab('Учётные записи')
        appearance.section(panel, 'Пользователи и роли', 'Собственный пароль можно изменить в профиле.')
        self.people = table(panel, [('Пользователь',340), ('Роль',260)])
        actions = bar(panel,self.people.master)
        button(actions,'Создать',lambda:self.account_dialog('add'),primary=True)
        button(actions,'Изменить роль',lambda:self.account_dialog('role'))
        button(actions,'Сбросить пароль',lambda:self.account_dialog('password'))
        self.refresh_users()

    def refresh_users(self):
        refill(self.people,((r['id'],(r['login'],ROLES[r['role']])) for r in self.store.users()))

    def account_dialog(self,action):
        login,role='',ROLES['operator']
        if action!='add':
            uid=int(selected(self.people))
            login,role=self.people.item(str(uid),'values')
            if uid==self.store.uid:
                raise ValueError('Собственная роль защищена. Для смены пароля откройте профиль.')
        fields=[('Имя пользователя','',None)] if action=='add' else []
        if action!='password':
            fields.append(('Роль',role,list(ROLES.values())))
        if action!='role':
            fields.extend([('Новый пароль','','password'),('Повтор пароля','','password')])
        def save(*args):
            if action!='role' and args[-1]!=args[-2]:
                raise ValueError('Пароли не совпадают.')
            if action=='password':
                self.store.change_user(uid,password=args[0])
            else:
                role_name=args[0 if action=='role' else 1]
                kind=next(k for k,v in ROLES.items() if v==role_name)
                if action=='role':
                    self.store.change_user(uid,role=kind)
                else:
                    self.store.create_user(args[0],args[2],kind)
            self.refresh_users()
            self.refresh_journal()
        title={'add':'Новая учётная запись','role':'Изменение роли · '+login,'password':'Сброс пароля · '+login}
        form_dialog(self.root,title[action],fields,save)

    def password_dialog(self):
        def save(old,new,again):
            if new!=again:
                raise ValueError('Пароли не совпадают.')
            self.store.change_password(old,new)
            if self.role=='admin':
                self.refresh_journal()
        form_dialog(self.root,'Изменение пароля',[(s,'','password') for s in
                    ('Прошлый пароль','Новый пароль','Повтор пароля')],save)

    def export_log(self):
        name = filedialog.asksaveasfilename(parent=self.root, defaultextension='.jsonl', filetypes=[('Журнал JSON Lines', '*.jsonl')])
        if name:
            if Path(name).resolve() == self.store.path:
                raise ValueError('Выберите отдельный файл для журнала.')
            with open(name, 'x', encoding='utf-8') as out:
                for row in self.journal_rows():
                    out.write(json.dumps(dict(row), ensure_ascii=False)+'\n')
            messagebox.showinfo('Журнал', 'Отфильтрованные записи сохранены.', parent=self.root)

    def verify_log(self):
        self.store.check_journal()
        messagebox.showinfo('Журнал', 'Проверка журнала завершена. Нарушений последовательности записей не обнаружено.', parent=self.root)

    def backup(self):
        name = filedialog.asksaveasfilename(parent=self.root, title='Новый файл копии', defaultextension='.sqlite3',
                                          filetypes=[('SQLite', '*.sqlite3')])
        if name:
            self.store.backup(name)
            self.refresh_journal()
            messagebox.showinfo('Резервная копия', 'Копия создана и проверена.', parent=self.root)

    def restore(self):
        name = filedialog.askopenfilename(parent=self.root, title='Резервная копия', filetypes=[('SQLite', '*.sqlite3 *.db')])
        if name and messagebox.askyesno('Восстановление', 'Рабочая база будет заменена выбранной копией. '
                'Разрешения из копии будут сброшены. Восстановление вернёт и ранее удалённые из карантина объекты, если они есть в копии. Текущее состояние сохранится отдельно. После операции потребуется повторный вход. Продолжить?', parent=self.root):
            before = self.store.restore(name)
            self.login_screen()
            messagebox.showinfo('Восстановление', 'Копия проверена и восстановлена. Предыдущее состояние: '+str(before), parent=self.root)
