import time
from typing import List
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

class GhostTraceFileHandler(FileSystemEventHandler):
    def __init__(self):
        self.events_count = 0

    def on_created(self, event):
        self.events_count += 1

    def on_modified(self, event):
        self.events_count += 1

class FileCollector:
    def __init__(self, monitored_paths: List[str]):
        self.monitored_paths = monitored_paths
        self.observer = Observer()
        self.handler = GhostTraceFileHandler()

    def start(self):
        for path in self.monitored_paths:
            try:
                self.observer.schedule(self.handler, path, recursive=True)
            except Exception:
                pass
        self.observer.start()

    def stop(self):
        self.observer.stop()
        self.observer.join()

    def get_event_count_and_reset(self) -> int:
        count = self.handler.events_count
        self.handler.events_count = 0
        return count

# Singleton-like usage for simplicity if needed
_global_file_collector = None

def init_file_collector(paths):
    global _global_file_collector
    _global_file_collector = FileCollector(paths)
    _global_file_collector.start()

def get_file_events():
    if _global_file_collector:
        return _global_file_collector.get_event_count_and_reset()
    return 0

def stop_file_collector():
    if _global_file_collector:
        _global_file_collector.stop()
