"""МКИ-DLP 6.4 · автономный запуск. В VS Code нажмите Run Python File."""
import os
import sys
import traceback
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUILD = "MKI-DLP 6.4 OFFLINE"
LOG = HERE / 'startup_error.txt'


@contextmanager
def instance_lock(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('a+b') as handle:
        if handle.tell() == 0:
            handle.write(b'0')
            handle.flush()
        handle.seek(0)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError('Для этой базы уже открыт другой экземпляр МКИ-DLP.') from exc
        yield


def main():
    root = None
    stage = 'Запуск Python'
    try:
        if sys.stdout is not None:
            print(BUILD, Path(__file__).resolve(), sys.executable, sep='\n', flush=True)
        if sys.version_info < (3, 10):
            raise RuntimeError('Выберите в VS Code Python 3.11 или 3.12 с поддержкой Tcl/Tk.')
        stage = 'Проверка папки программы'
        required = ('database.py', 'interface.py', 'inspection.py', 'schema.sql',
                    'finance.py', 'docx_output.py', 'mki_libs.zip', 'redaction.py')
        missing = [name for name in required if not (HERE / name).is_file()]
        if missing:
            raise RuntimeError('Распакуйте архив полностью. Отсутствуют файлы ' + ', '.join(missing))
        sys.path.insert(0, str(HERE))
        stage = 'Загрузка Tkinter'
        import tkinter as tk
        stage = 'Загрузка модулей МКИ'
        from database import DB_FILE, Store
        from interface import Desktop
        stage = 'Запуск окна Tkinter'
        root = tk.Tk()
        stage = 'Подключение SQLite'
        with instance_lock(DB_FILE.with_suffix('.lock')):
            store = Store()
            stage = 'Открытие интерфейса'
            app = Desktop(root, store)
            stage = 'Работа приложения'
            root.mainloop()
        return 0
    except Exception as exc:
        # В файле нет полных путей, локальных переменных или текста документов.
        frames = traceback.extract_tb(exc.__traceback__)
        diagnostic = [BUILD, 'Python ' + sys.version.split()[0], sys.platform,
                      stage, type(exc).__name__]
        if isinstance(exc, ImportError) and exc.name:
            diagnostic.append('Модуль ' + exc.name)
        if isinstance(exc, OSError):
            diagnostic.append('Код ' + str(getattr(exc, 'winerror', None) or exc.errno))
        if stage == 'Проверка папки программы' and isinstance(exc, RuntimeError):
            diagnostic.append(str(exc))
        diagnostic.extend(f'{Path(f.filename).name} {f.lineno} {f.name}' for f in frames[-6:])
        message = stage + '\n' + str(exc)
        try:
            LOG.write_text('\n'.join(diagnostic), encoding='utf-8')
            message += '\n\nДиагностика сохранена рядом с main.py в startup_error.txt'
        except OSError:
            pass
        if sys.stderr is not None:
            traceback.print_exc()
        try:
            from tkinter import messagebox
            messagebox.showerror('МКИ-DLP 6.4 · Ошибка запуска', message, parent=root)
        except Exception:
            if os.name == 'nt':
                import ctypes
                ctypes.windll.user32.MessageBoxW(None, message, BUILD, 16)
        return 1


if __name__ == '__main__':
    sys.exit(main())
