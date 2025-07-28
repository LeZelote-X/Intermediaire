#!/usr/bin/env python3
"""
Scripts d'Administration Système - Projet 09
Suite complète d'outils d'administration système automatisés
Auteur: Système de Sécurité Informatique
Date: Juillet 2025
"""

import os
import sys
import json
import shutil
import psutil
import logging
import argparse
import subprocess
import datetime
import sqlite3
import smtplib
import tarfile
import gzip
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, asdict
try:
    from email.mime.text import MimeText
    from email.mime.multipart import MimeMultipart
    from email.mime.base import MimeBase
    from email import encoders
except ImportError:
    # Fallback pour certains environnements
    MimeText = None
    MimeMultipart = None
    MimeBase = None
    encoders = None
import configparser
import schedule
import time
import threading
from concurrent.futures import ThreadPoolExecutor
import hashlib

# Configuration du logging
def setup_logging(log_file: str = "sysadmin.log", log_level: str = "INFO"):
    """Configuration du système de logging"""
    numeric_level = getattr(logging, log_level.upper(), None)
    if not isinstance(numeric_level, int):
        raise ValueError(f'Invalid log level: {log_level}')
    
    logging.basicConfig(
        level=numeric_level,
        format='%(asctime)s - %(name)s - %(levelname)s - [%(module)s:%(funcName)s:%(lineno)d] - %(message)s',
        handlers=[
            logging.FileHandler(log_file),
            logging.StreamHandler(sys.stdout)
        ]
    )
    return logging.getLogger(__name__)

logger = setup_logging()

@dataclass
class SystemInfo:
    """Classe pour stocker les informations système"""
    timestamp: str
    hostname: str
    cpu_percent: float
    memory_percent: float
    memory_available: int
    memory_total: int
    disk_usage: Dict[str, Dict[str, Any]]
    network_stats: Dict[str, Any]
    processes_count: int
    uptime: str
    load_average: Tuple[float, float, float]
    temperatures: Dict[str, float]

@dataclass
class BackupInfo:
    """Classe pour stocker les informations de sauvegarde"""
    backup_id: str
    timestamp: str
    source_path: str
    destination_path: str
    backup_size: int
    compression_ratio: float
    duration: float
    files_count: int
    success: bool
    checksum: str

class ConfigManager:
    """Gestionnaire de configuration"""
    
    def __init__(self, config_file: str = "sysadmin.conf"):
        self.config_file = config_file
        self.config = configparser.ConfigParser()
        self.load_config()
    
    def load_config(self):
        """Charge la configuration depuis le fichier"""
        if os.path.exists(self.config_file):
            self.config.read(self.config_file)
            logger.info(f"Configuration chargée depuis {self.config_file}")
        else:
            self.create_default_config()
            logger.info("Configuration par défaut créée")
    
    def create_default_config(self):
        """Crée une configuration par défaut"""
        self.config.add_section('BACKUP')
        self.config.set('BACKUP', 'source_dirs', '/home,/etc,/var/log')
        self.config.set('BACKUP', 'destination', '/backup')
        self.config.set('BACKUP', 'compression', 'gzip')
        self.config.set('BACKUP', 'retention_days', '30')
        self.config.set('BACKUP', 'exclude_patterns', '*.tmp,*.cache,__pycache__')
        
        self.config.add_section('MONITORING')
        self.config.set('MONITORING', 'cpu_threshold', '80')
        self.config.set('MONITORING', 'memory_threshold', '85')
        self.config.set('MONITORING', 'disk_threshold', '90')
        self.config.set('MONITORING', 'check_interval', '300')
        
        self.config.add_section('CLEANUP')
        self.config.set('CLEANUP', 'temp_dirs', '/tmp,/var/tmp')
        self.config.set('CLEANUP', 'log_retention_days', '7')
        self.config.set('CLEANUP', 'cache_dirs', '/var/cache')
        self.config.set('CLEANUP', 'package_cache_cleanup', 'true')
        
        self.config.add_section('REPORTING')
        self.config.set('REPORTING', 'email_enabled', 'false')
        self.config.set('REPORTING', 'smtp_server', 'localhost')
        self.config.set('REPORTING', 'smtp_port', '587')
        self.config.set('REPORTING', 'email_from', 'sysadmin@localhost')
        self.config.set('REPORTING', 'email_to', 'admin@localhost')
        
        self.config.add_section('DATABASE')
        self.config.set('DATABASE', 'db_file', 'sysadmin.db')
        self.config.set('DATABASE', 'keep_records_days', '90')
        
        self.save_config()
    
    def save_config(self):
        """Sauvegarde la configuration"""
        with open(self.config_file, 'w') as f:
            self.config.write(f)
    
    def get(self, section: str, key: str, fallback: str = None):
        """Récupère une valeur de configuration"""
        return self.config.get(section, key, fallback=fallback)
    
    def getint(self, section: str, key: str, fallback: int = None):
        """Récupère une valeur entière de configuration"""
        return self.config.getint(section, key, fallback=fallback)
    
    def getboolean(self, section: str, key: str, fallback: bool = None):
        """Récupère une valeur booléenne de configuration"""
        return self.config.getboolean(section, key, fallback=fallback)

class DatabaseManager:
    """Gestionnaire de base de données pour stocker les métriques"""
    
    def __init__(self, db_file: str = "sysadmin.db"):
        self.db_file = db_file
        self.init_database()
    
    def init_database(self):
        """Initialise la base de données"""
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            
            # Table pour les informations système
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS system_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    cpu_percent REAL,
                    memory_percent REAL,
                    memory_available INTEGER,
                    memory_total INTEGER,
                    disk_usage TEXT,
                    network_stats TEXT,
                    processes_count INTEGER,
                    uptime TEXT,
                    load_average TEXT,
                    temperatures TEXT
                )
            ''')
            
            # Table pour les sauvegardes
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS backups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    backup_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    destination_path TEXT NOT NULL,
                    backup_size INTEGER,
                    compression_ratio REAL,
                    duration REAL,
                    files_count INTEGER,
                    success BOOLEAN,
                    checksum TEXT
                )
            ''')
            
            # Table pour les événements système
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS system_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    event_level TEXT NOT NULL,
                    message TEXT NOT NULL,
                    details TEXT
                )
            ''')
            
            conn.commit()
            logger.info("Base de données initialisée")
    
    def insert_system_metrics(self, metrics: SystemInfo):
        """Insère des métriques système"""
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO system_metrics 
                (timestamp, hostname, cpu_percent, memory_percent, memory_available, 
                 memory_total, disk_usage, network_stats, processes_count, uptime, 
                 load_average, temperatures)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                metrics.timestamp, metrics.hostname, metrics.cpu_percent,
                metrics.memory_percent, metrics.memory_available, metrics.memory_total,
                json.dumps(metrics.disk_usage), json.dumps(metrics.network_stats),
                metrics.processes_count, metrics.uptime,
                json.dumps(metrics.load_average), json.dumps(metrics.temperatures)
            ))
            conn.commit()
    
    def insert_backup_info(self, backup: BackupInfo):
        """Insère les informations de sauvegarde"""
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT OR REPLACE INTO backups 
                (backup_id, timestamp, source_path, destination_path, backup_size,
                 compression_ratio, duration, files_count, success, checksum)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                backup.backup_id, backup.timestamp, backup.source_path,
                backup.destination_path, backup.backup_size, backup.compression_ratio,
                backup.duration, backup.files_count, backup.success, backup.checksum
            ))
            conn.commit()
    
    def log_event(self, event_type: str, level: str, message: str, details: str = None):
        """Enregistre un événement système"""
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO system_events (timestamp, event_type, event_level, message, details)
                VALUES (?, ?, ?, ?, ?)
            ''', (
                datetime.datetime.now().isoformat(),
                event_type, level, message, details
            ))
            conn.commit()
    
    def get_recent_metrics(self, hours: int = 24) -> List[Dict[str, Any]]:
        """Récupère les métriques récentes"""
        cutoff = datetime.datetime.now() - datetime.timedelta(hours=hours)
        
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM system_metrics 
                WHERE timestamp > ?
                ORDER BY timestamp DESC
            ''', (cutoff.isoformat(),))
            
            columns = [description[0] for description in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]
    
    def cleanup_old_records(self, days: int):
        """Nettoie les anciens enregistrements"""
        cutoff = datetime.datetime.now() - datetime.timedelta(days=days)
        
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            
            # Nettoyer les métriques
            cursor.execute('DELETE FROM system_metrics WHERE timestamp < ?', (cutoff.isoformat(),))
            deleted_metrics = cursor.rowcount
            
            # Nettoyer les événements
            cursor.execute('DELETE FROM system_events WHERE timestamp < ?', (cutoff.isoformat(),))
            deleted_events = cursor.rowcount
            
            conn.commit()
            
            logger.info(f"Nettoyage DB: {deleted_metrics} métriques, {deleted_events} événements supprimés")

class SystemMonitor:
    """Moniteur des ressources système"""
    
    def __init__(self, config: ConfigManager, db: DatabaseManager):
        self.config = config
        self.db = db
    
    def get_system_info(self) -> SystemInfo:
        """Collecte les informations système"""
        try:
            # Informations CPU
            cpu_percent = psutil.cpu_percent(interval=1)
            load_avg = os.getloadavg() if hasattr(os, 'getloadavg') else (0, 0, 0)
            
            # Informations mémoire
            memory = psutil.virtual_memory()
            
            # Informations disque
            disk_usage = {}
            for partition in psutil.disk_partitions():
                try:
                    usage = psutil.disk_usage(partition.mountpoint)
                    disk_usage[partition.mountpoint] = {
                        'total': usage.total,
                        'used': usage.used,
                        'free': usage.free,
                        'percent': (usage.used / usage.total) * 100,
                        'filesystem': partition.fstype
                    }
                except PermissionError:
                    continue
            
            # Informations réseau
            network_stats = {}
            net_io = psutil.net_io_counters(pernic=True)
            for interface, stats in net_io.items():
                network_stats[interface] = {
                    'bytes_sent': stats.bytes_sent,
                    'bytes_recv': stats.bytes_recv,
                    'packets_sent': stats.packets_sent,
                    'packets_recv': stats.packets_recv,
                    'errin': stats.errin,
                    'errout': stats.errout
                }
            
            # Températures (si disponibles)
            temperatures = {}
            try:
                temps = psutil.sensors_temperatures()
                for name, entries in temps.items():
                    for entry in entries:
                        temperatures[f"{name}_{entry.label or 'temp'}"] = entry.current
            except (AttributeError, OSError):
                pass
            
            # Uptime
            boot_time = datetime.datetime.fromtimestamp(psutil.boot_time())
            uptime = str(datetime.datetime.now() - boot_time)
            
            return SystemInfo(
                timestamp=datetime.datetime.now().isoformat(),
                hostname=os.uname().nodename,
                cpu_percent=cpu_percent,
                memory_percent=memory.percent,
                memory_available=memory.available,
                memory_total=memory.total,
                disk_usage=disk_usage,
                network_stats=network_stats,
                processes_count=len(psutil.pids()),
                uptime=uptime,
                load_average=load_avg,
                temperatures=temperatures
            )
            
        except Exception as e:
            logger.error(f"Erreur lors de la collecte des informations système: {e}")
            raise
    
    def check_thresholds(self, info: SystemInfo) -> List[str]:
        """Vérifie les seuils d'alerte"""
        alerts = []
        
        # Seuil CPU
        cpu_threshold = self.config.getint('MONITORING', 'cpu_threshold', 80)
        if info.cpu_percent > cpu_threshold:
            alerts.append(f"CPU élevé: {info.cpu_percent:.1f}% (seuil: {cpu_threshold}%)")
        
        # Seuil mémoire
        memory_threshold = self.config.getint('MONITORING', 'memory_threshold', 85)
        if info.memory_percent > memory_threshold:
            alerts.append(f"Mémoire élevée: {info.memory_percent:.1f}% (seuil: {memory_threshold}%)")
        
        # Seuils disque
        disk_threshold = self.config.getint('MONITORING', 'disk_threshold', 90)
        for mount, usage in info.disk_usage.items():
            if usage['percent'] > disk_threshold:
                alerts.append(f"Disque plein {mount}: {usage['percent']:.1f}% (seuil: {disk_threshold}%)")
        
        return alerts
    
    def monitor_continuous(self, interval: int = 300):
        """Monitoring en continu"""
        logger.info(f"Démarrage du monitoring continu (intervalle: {interval}s)")
        
        while True:
            try:
                info = self.get_system_info()
                self.db.insert_system_metrics(info)
                
                alerts = self.check_thresholds(info)
                for alert in alerts:
                    logger.warning(alert)
                    self.db.log_event('ALERT', 'WARNING', alert)
                
                time.sleep(interval)
                
            except KeyboardInterrupt:
                logger.info("Monitoring interrompu par l'utilisateur")
                break
            except Exception as e:
                logger.error(f"Erreur dans le monitoring: {e}")
                time.sleep(60)  # Attendre avant de recommencer

class BackupManager:
    """Gestionnaire de sauvegardes"""
    
    def __init__(self, config: ConfigManager, db: DatabaseManager):
        self.config = config
        self.db = db
    
    def create_backup(self, source_dirs: List[str] = None, destination: str = None) -> BackupInfo:
        """Crée une sauvegarde"""
        if source_dirs is None:
            source_dirs = self.config.get('BACKUP', 'source_dirs', '/home').split(',')
        
        if destination is None:
            destination = self.config.get('BACKUP', 'destination', '/backup')
        
        # Créer le répertoire de destination
        os.makedirs(destination, exist_ok=True)
        
        # Générer un ID unique pour la sauvegarde
        timestamp = datetime.datetime.now()
        backup_id = f"backup_{timestamp.strftime('%Y%m%d_%H%M%S')}"
        
        # Nom du fichier de sauvegarde
        backup_file = os.path.join(destination, f"{backup_id}.tar.gz")
        
        logger.info(f"Démarrage de la sauvegarde: {backup_id}")
        start_time = time.time()
        
        try:
            files_count = 0
            total_size = 0
            exclude_patterns = self.config.get('BACKUP', 'exclude_patterns', '').split(',')
            
            with tarfile.open(backup_file, 'w:gz') as tar:
                for source_dir in source_dirs:
                    source_dir = source_dir.strip()
                    if not os.path.exists(source_dir):
                        logger.warning(f"Répertoire source inexistant: {source_dir}")
                        continue
                    
                    logger.info(f"Sauvegarde de: {source_dir}")
                    
                    for root, dirs, files in os.walk(source_dir):
                        # Filtrer les répertoires exclus
                        dirs[:] = [d for d in dirs if not self._should_exclude(d, exclude_patterns)]
                        
                        for file in files:
                            if self._should_exclude(file, exclude_patterns):
                                continue
                            
                            file_path = os.path.join(root, file)
                            try:
                                tar.add(file_path, arcname=os.path.relpath(file_path, '/'))
                                files_count += 1
                                total_size += os.path.getsize(file_path)
                                
                                if files_count % 1000 == 0:
                                    logger.info(f"Fichiers traités: {files_count}")
                                    
                            except (PermissionError, FileNotFoundError, OSError) as e:
                                logger.warning(f"Impossible de sauvegarder {file_path}: {e}")
            
            duration = time.time() - start_time
            backup_size = os.path.getsize(backup_file)
            compression_ratio = (total_size - backup_size) / total_size * 100 if total_size > 0 else 0
            
            # Calculer le checksum
            checksum = self._calculate_checksum(backup_file)
            
            backup_info = BackupInfo(
                backup_id=backup_id,
                timestamp=timestamp.isoformat(),
                source_path=','.join(source_dirs),
                destination_path=backup_file,
                backup_size=backup_size,
                compression_ratio=compression_ratio,
                duration=duration,
                files_count=files_count,
                success=True,
                checksum=checksum
            )
            
            # Sauvegarder les informations
            self.db.insert_backup_info(backup_info)
            self.db.log_event('BACKUP', 'INFO', f'Sauvegarde terminée: {backup_id}')
            
            logger.info(f"Sauvegarde terminée: {backup_file}")
            logger.info(f"Fichiers: {files_count}, Taille: {self._format_bytes(backup_size)}, "
                       f"Compression: {compression_ratio:.1f}%, Durée: {duration:.1f}s")
            
            return backup_info
            
        except Exception as e:
            logger.error(f"Erreur lors de la sauvegarde: {e}")
            
            # Nettoyer le fichier en cas d'erreur
            if os.path.exists(backup_file):
                os.remove(backup_file)
            
            backup_info = BackupInfo(
                backup_id=backup_id,
                timestamp=timestamp.isoformat(),
                source_path=','.join(source_dirs),
                destination_path=backup_file,
                backup_size=0,
                compression_ratio=0,
                duration=time.time() - start_time,
                files_count=0,
                success=False,
                checksum=""
            )
            
            self.db.insert_backup_info(backup_info)
            self.db.log_event('BACKUP', 'ERROR', f'Erreur sauvegarde: {backup_id}', str(e))
            
            raise
    
    def _should_exclude(self, path: str, patterns: List[str]) -> bool:
        """Vérifie si un chemin doit être exclu"""
        import fnmatch
        for pattern in patterns:
            pattern = pattern.strip()
            if pattern and fnmatch.fnmatch(path, pattern):
                return True
        return False
    
    def _calculate_checksum(self, file_path: str) -> str:
        """Calcule le checksum MD5 d'un fichier"""
        hash_md5 = hashlib.md5()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_md5.update(chunk)
        return hash_md5.hexdigest()
    
    def _format_bytes(self, bytes_value: int) -> str:
        """Formate les bytes en unités lisibles"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if bytes_value < 1024.0:
                return f"{bytes_value:.1f} {unit}"
            bytes_value /= 1024.0
        return f"{bytes_value:.1f} PB"
    
    def cleanup_old_backups(self):
        """Nettoie les anciennes sauvegardes"""
        retention_days = self.config.getint('BACKUP', 'retention_days', 30)
        destination = self.config.get('BACKUP', 'destination', '/backup')
        
        cutoff_date = datetime.datetime.now() - datetime.timedelta(days=retention_days)
        deleted_count = 0
        freed_space = 0
        
        logger.info(f"Nettoyage des sauvegardes de plus de {retention_days} jours")
        
        try:
            for file_name in os.listdir(destination):
                file_path = os.path.join(destination, file_name)
                if os.path.isfile(file_path) and file_name.startswith('backup_'):
                    file_mtime = datetime.datetime.fromtimestamp(os.path.getmtime(file_path))
                    
                    if file_mtime < cutoff_date:
                        file_size = os.path.getsize(file_path)
                        os.remove(file_path)
                        deleted_count += 1
                        freed_space += file_size
                        logger.info(f"Sauvegarde supprimée: {file_name}")
            
            logger.info(f"Nettoyage terminé: {deleted_count} fichiers, {self._format_bytes(freed_space)} libérés")
            self.db.log_event('CLEANUP', 'INFO', 
                            f'Nettoyage sauvegardes: {deleted_count} fichiers supprimés')
            
        except Exception as e:
            logger.error(f"Erreur lors du nettoyage des sauvegardes: {e}")
    
    def verify_backup(self, backup_file: str) -> bool:
        """Vérifie l'intégrité d'une sauvegarde"""
        try:
            logger.info(f"Vérification de l'intégrité: {backup_file}")
            
            # Vérifier que le fichier tar.gz est valide
            with tarfile.open(backup_file, 'r:gz') as tar:
                # Essayer de lister tous les fichiers
                members = tar.getmembers()
                logger.info(f"Archive valide: {len(members)} fichiers")
                return True
                
        except Exception as e:
            logger.error(f"Archive corrompue {backup_file}: {e}")
            return False

class SystemCleaner:
    """Nettoyeur de système"""
    
    def __init__(self, config: ConfigManager, db: DatabaseManager):
        self.config = config
        self.db = db
    
    def cleanup_temp_files(self) -> Dict[str, Any]:
        """Nettoie les fichiers temporaires"""
        temp_dirs = self.config.get('CLEANUP', 'temp_dirs', '/tmp,/var/tmp').split(',')
        
        total_freed = 0
        files_deleted = 0
        dirs_cleaned = 0
        
        logger.info("Nettoyage des fichiers temporaires")
        
        for temp_dir in temp_dirs:
            temp_dir = temp_dir.strip()
            if not os.path.exists(temp_dir):
                continue
            
            logger.info(f"Nettoyage de: {temp_dir}")
            freed, deleted = self._clean_directory(temp_dir, age_days=7)
            total_freed += freed
            files_deleted += deleted
            dirs_cleaned += 1
        
        result = {
            'directories_cleaned': dirs_cleaned,
            'files_deleted': files_deleted,
            'space_freed': total_freed,
            'space_freed_formatted': self._format_bytes(total_freed)
        }
        
        logger.info(f"Nettoyage temp terminé: {files_deleted} fichiers, "
                   f"{self._format_bytes(total_freed)} libérés")
        
        self.db.log_event('CLEANUP', 'INFO', 
                         f'Nettoyage temp: {files_deleted} fichiers supprimés')
        
        return result
    
    def cleanup_logs(self) -> Dict[str, Any]:
        """Nettoie les anciens fichiers de log"""
        log_retention = self.config.getint('CLEANUP', 'log_retention_days', 7)
        log_dirs = ['/var/log', '/tmp', '.']
        
        total_freed = 0
        files_deleted = 0
        
        logger.info(f"Nettoyage des logs de plus de {log_retention} jours")
        
        for log_dir in log_dirs:
            if not os.path.exists(log_dir):
                continue
            
            for root, dirs, files in os.walk(log_dir):
                for file in files:
                    if file.endswith(('.log', '.log.gz', '.log.bz2', '.1', '.2', '.3')):
                        file_path = os.path.join(root, file)
                        try:
                            file_age = datetime.datetime.now() - datetime.datetime.fromtimestamp(
                                os.path.getmtime(file_path)
                            )
                            
                            if file_age.days > log_retention:
                                file_size = os.path.getsize(file_path)
                                os.remove(file_path)
                                total_freed += file_size
                                files_deleted += 1
                                
                        except (PermissionError, FileNotFoundError, OSError):
                            continue
        
        result = {
            'files_deleted': files_deleted,
            'space_freed': total_freed,
            'space_freed_formatted': self._format_bytes(total_freed)
        }
        
        logger.info(f"Nettoyage logs terminé: {files_deleted} fichiers, "
                   f"{self._format_bytes(total_freed)} libérés")
        
        return result
    
    def cleanup_package_cache(self) -> Dict[str, Any]:
        """Nettoie le cache des packages"""
        if not self.config.getboolean('CLEANUP', 'package_cache_cleanup', True):
            return {'skipped': True}
        
        freed_space = 0
        commands_run = []
        
        logger.info("Nettoyage du cache des packages")
        
        # Détection de la distribution
        cleanup_commands = []
        
        # Ubuntu/Debian
        if shutil.which('apt'):
            cleanup_commands.extend([
                ['apt', 'clean'],
                ['apt', 'autoclean'],
                ['apt', 'autoremove', '-y']
            ])
        
        # CentOS/RHEL/Fedora
        if shutil.which('yum'):
            cleanup_commands.append(['yum', 'clean', 'all'])
        
        if shutil.which('dnf'):
            cleanup_commands.append(['dnf', 'clean', 'all'])
        
        # Arch Linux
        if shutil.which('pacman'):
            cleanup_commands.append(['pacman', '-Sc', '--noconfirm'])
        
        for cmd in cleanup_commands:
            try:
                logger.info(f"Exécution: {' '.join(cmd)}")
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
                commands_run.append({
                    'command': ' '.join(cmd),
                    'returncode': result.returncode,
                    'output': result.stdout
                })
                
            except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError) as e:
                logger.warning(f"Erreur commande {' '.join(cmd)}: {e}")
        
        result = {
            'commands_executed': len(commands_run),
            'commands_details': commands_run
        }
        
        self.db.log_event('CLEANUP', 'INFO', 
                         f'Nettoyage cache packages: {len(commands_run)} commandes')
        
        return result
    
    def _clean_directory(self, directory: str, age_days: int = 7) -> Tuple[int, int]:
        """Nettoie un répertoire des fichiers anciens"""
        total_freed = 0
        files_deleted = 0
        cutoff_date = datetime.datetime.now() - datetime.timedelta(days=age_days)
        
        try:
            for root, dirs, files in os.walk(directory):
                for file in files:
                    file_path = os.path.join(root, file)
                    try:
                        file_mtime = datetime.datetime.fromtimestamp(os.path.getmtime(file_path))
                        
                        if file_mtime < cutoff_date:
                            file_size = os.path.getsize(file_path)
                            os.remove(file_path)
                            total_freed += file_size
                            files_deleted += 1
                            
                    except (PermissionError, FileNotFoundError, OSError):
                        continue
        
        except PermissionError:
            logger.warning(f"Permission refusée pour nettoyer: {directory}")
        
        return total_freed, files_deleted
    
    def _format_bytes(self, bytes_value: int) -> str:
        """Formate les bytes en unités lisibles"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if bytes_value < 1024.0:
                return f"{bytes_value:.1f} {unit}"
            bytes_value /= 1024.0
        return f"{bytes_value:.1f} PB"
    
    def full_cleanup(self) -> Dict[str, Any]:
        """Effectue un nettoyage complet du système"""
        logger.info("Démarrage du nettoyage complet du système")
        
        results = {}
        
        # Nettoyage des fichiers temporaires
        results['temp_cleanup'] = self.cleanup_temp_files()
        
        # Nettoyage des logs
        results['log_cleanup'] = self.cleanup_logs()
        
        # Nettoyage du cache des packages
        results['package_cleanup'] = self.cleanup_package_cache()
        
        # Calcul du total
        total_freed = (
            results['temp_cleanup'].get('space_freed', 0) +
            results['log_cleanup'].get('space_freed', 0)
        )
        
        total_files = (
            results['temp_cleanup'].get('files_deleted', 0) +
            results['log_cleanup'].get('files_deleted', 0)
        )
        
        results['summary'] = {
            'total_files_deleted': total_files,
            'total_space_freed': total_freed,
            'total_space_freed_formatted': self._format_bytes(total_freed)
        }
        
        logger.info(f"Nettoyage complet terminé: {total_files} fichiers, "
                   f"{self._format_bytes(total_freed)} libérés")
        
        return results

# Suite dans le prochain fichier...
class ReportGenerator:
    """Générateur de rapports système"""
    
    def __init__(self, config: ConfigManager, db: DatabaseManager):
        self.config = config
        self.db = db
    
    def generate_system_report(self, hours: int = 24) -> Dict[str, Any]:
        """Génère un rapport système détaillé"""
        logger.info(f"Génération du rapport système pour les dernières {hours}h")
        
        # Récupérer les métriques récentes
        metrics = self.db.get_recent_metrics(hours)
        
        if not metrics:
            return {'error': 'Aucune donnée disponible'}
        
        # Calculer les statistiques
        cpu_values = [m['cpu_percent'] for m in metrics if m['cpu_percent'] is not None]
        memory_values = [m['memory_percent'] for m in metrics if m['memory_percent'] is not None]
        
        report = {
            'generation_time': datetime.datetime.now().isoformat(),
            'period_hours': hours,
            'hostname': metrics[0]['hostname'],
            'metrics_count': len(metrics),
            'cpu_stats': self._calculate_stats(cpu_values),
            'memory_stats': self._calculate_stats(memory_values),
            'current_status': metrics[0] if metrics else None,
            'alerts_summary': self._get_alerts_summary(hours)
        }
        
        return report
    
    def _calculate_stats(self, values: List[float]) -> Dict[str, float]:
        """Calcule les statistiques d'une série de valeurs"""
        if not values:
            return {}
        
        return {
            'min': min(values),
            'max': max(values),
            'avg': sum(values) / len(values),
            'current': values[0] if values else 0
        }
    
    def _get_alerts_summary(self, hours: int) -> Dict[str, Any]:
        """Résumé des alertes récentes"""
        cutoff = datetime.datetime.now() - datetime.timedelta(hours=hours)
        
        with sqlite3.connect(self.db.db_file) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT event_level, COUNT(*) as count
                FROM system_events 
                WHERE timestamp > ? AND event_type = 'ALERT'
                GROUP BY event_level
            ''', (cutoff.isoformat(),))
            
            alerts = {row[0]: row[1] for row in cursor.fetchall()}
            
        return {
            'total_alerts': sum(alerts.values()),
            'by_level': alerts
        }
    
    def send_email_report(self, report: Dict[str, Any]) -> bool:
        """Envoie le rapport par email"""
        if not self.config.getboolean('REPORTING', 'email_enabled', False):
            logger.info("Envoi d'email désactivé")
            return False
        
        if not MimeText or not MimeMultipart:
            logger.warning("Modules email non disponibles - fonctionnalité d'email désactivée")
            return False
        
        try:
            smtp_server = self.config.get('REPORTING', 'smtp_server', 'localhost')
            smtp_port = self.config.getint('REPORTING', 'smtp_port', 587)
            email_from = self.config.get('REPORTING', 'email_from', 'sysadmin@localhost')
            email_to = self.config.get('REPORTING', 'email_to', 'admin@localhost')
            
            # Créer le message
            msg = MimeMultipart()
            msg['From'] = email_from
            msg['To'] = email_to
            msg['Subject'] = f"Rapport Système - {report.get('hostname', 'Unknown')}"
            
            # Corps du message
            body = self._format_report_email(report)
            msg.attach(MimeText(body, 'html'))
            
            # Envoyer l'email
            with smtplib.SMTP(smtp_server, smtp_port) as server:
                server.starttls()
                server.send_message(msg)
            
            logger.info(f"Rapport envoyé par email à {email_to}")
            return True
            
        except Exception as e:
            logger.error(f"Erreur envoi email: {e}")
            return False
    
    def _format_report_email(self, report: Dict[str, Any]) -> str:
        """Formate le rapport en HTML pour email"""
        html = f"""
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; }}
                .header {{ background-color: #f0f0f0; padding: 10px; }}
                .metric {{ margin: 10px 0; }}
                .alert {{ color: red; font-weight: bold; }}
                table {{ border-collapse: collapse; width: 100%; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                th {{ background-color: #f2f2f2; }}
            </style>
        </head>
        <body>
            <div class="header">
                <h2>Rapport Système - {report.get('hostname', 'Unknown')}</h2>
                <p>Généré le: {report.get('generation_time', 'N/A')}</p>
                <p>Période: {report.get('period_hours', 0)} heures</p>
            </div>
            
            <h3>Statistiques CPU</h3>
            <table>
                <tr><th>Métrique</th><th>Valeur</th></tr>
                <tr><td>Actuel</td><td>{report.get('cpu_stats', {}).get('current', 0):.1f}%</td></tr>
                <tr><td>Moyenne</td><td>{report.get('cpu_stats', {}).get('avg', 0):.1f}%</td></tr>
                <tr><td>Maximum</td><td>{report.get('cpu_stats', {}).get('max', 0):.1f}%</td></tr>
            </table>
            
            <h3>Statistiques Mémoire</h3>
            <table>
                <tr><th>Métrique</th><th>Valeur</th></tr>
                <tr><td>Actuel</td><td>{report.get('memory_stats', {}).get('current', 0):.1f}%</td></tr>
                <tr><td>Moyenne</td><td>{report.get('memory_stats', {}).get('avg', 0):.1f}%</td></tr>
                <tr><td>Maximum</td><td>{report.get('memory_stats', {}).get('max', 0):.1f}%</td></tr>
            </table>
            
            <h3>Alertes</h3>
            <p>Total des alertes: {report.get('alerts_summary', {}).get('total_alerts', 0)}</p>
        </body>
        </html>
        """
        return html

class SysAdminCLI:
    """Interface en ligne de commande principale"""
    
    def __init__(self):
        self.config = ConfigManager()
        self.db = DatabaseManager(self.config.get('DATABASE', 'db_file', 'sysadmin.db'))
        self.monitor = SystemMonitor(self.config, self.db)
        self.backup = BackupManager(self.config, self.db)
        self.cleaner = SystemCleaner(self.config, self.db)
        self.reporter = ReportGenerator(self.config, self.db)
    
    def run(self):
        """Point d'entrée principal"""
        parser = argparse.ArgumentParser(
            description='Scripts d\'Administration Système - Projet 09',
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Exemples:
  python sysadmin.py monitor --once          # Collecte les métriques une fois
  python sysadmin.py monitor --continuous    # Monitoring continu
  python sysadmin.py backup --create         # Crée une sauvegarde
  python sysadmin.py cleanup --temp          # Nettoie les fichiers temporaires
  python sysadmin.py report --generate       # Génère un rapport système
  python sysadmin.py schedule --setup        # Configure les tâches automatiques
            """
        )
        
        subparsers = parser.add_subparsers(dest='command', help='Commandes disponibles')
        
        # Commande monitor
        monitor_parser = subparsers.add_parser('monitor', help='Monitoring système')
        monitor_group = monitor_parser.add_mutually_exclusive_group(required=True)
        monitor_group.add_argument('--once', action='store_true', help='Collecte unique')
        monitor_group.add_argument('--continuous', action='store_true', help='Monitoring continu')
        monitor_parser.add_argument('--interval', type=int, default=300, help='Intervalle en secondes')
        
        # Commande backup
        backup_parser = subparsers.add_parser('backup', help='Gestion des sauvegardes')
        backup_group = backup_parser.add_mutually_exclusive_group(required=True)
        backup_group.add_argument('--create', action='store_true', help='Crée une sauvegarde')
        backup_group.add_argument('--cleanup', action='store_true', help='Nettoie les anciennes sauvegardes')
        backup_group.add_argument('--verify', type=str, help='Vérifie une sauvegarde')
        backup_parser.add_argument('--sources', type=str, help='Répertoires source (séparés par des virgules)')
        backup_parser.add_argument('--destination', type=str, help='Répertoire de destination')
        
        # Commande cleanup
        cleanup_parser = subparsers.add_parser('cleanup', help='Nettoyage système')
        cleanup_group = cleanup_parser.add_mutually_exclusive_group(required=True)
        cleanup_group.add_argument('--temp', action='store_true', help='Nettoie les fichiers temporaires')
        cleanup_group.add_argument('--logs', action='store_true', help='Nettoie les anciens logs')
        cleanup_group.add_argument('--packages', action='store_true', help='Nettoie le cache des packages')
        cleanup_group.add_argument('--full', action='store_true', help='Nettoyage complet')
        
        # Commande report
        report_parser = subparsers.add_parser('report', help='Rapports système')
        report_group = report_parser.add_mutually_exclusive_group(required=True)
        report_group.add_argument('--generate', action='store_true', help='Génère un rapport')
        report_group.add_argument('--email', action='store_true', help='Envoie le rapport par email')
        report_parser.add_argument('--hours', type=int, default=24, help='Période en heures')
        
        # Commande schedule
        schedule_parser = subparsers.add_parser('schedule', help='Planification des tâches')
        schedule_group = schedule_parser.add_mutually_exclusive_group(required=True)
        schedule_group.add_argument('--setup', action='store_true', help='Configure les tâches cron')
        schedule_group.add_argument('--daemon', action='store_true', help='Lance le daemon de planification')
        
        # Commande info
        info_parser = subparsers.add_parser('info', help='Informations système')
        info_parser.add_argument('--detailed', action='store_true', help='Informations détaillées')
        
        args = parser.parse_args()
        
        if not args.command:
            parser.print_help()
            return
        
        try:
            if args.command == 'monitor':
                self._handle_monitor(args)
            elif args.command == 'backup':
                self._handle_backup(args)
            elif args.command == 'cleanup':
                self._handle_cleanup(args)
            elif args.command == 'report':
                self._handle_report(args)
            elif args.command == 'schedule':
                self._handle_schedule(args)
            elif args.command == 'info':
                self._handle_info(args)
                
        except KeyboardInterrupt:
            logger.info("Opération interrompue par l'utilisateur")
        except Exception as e:
            logger.error(f"Erreur: {e}")
            sys.exit(1)
    
    def _handle_monitor(self, args):
        """Gère les commandes de monitoring"""
        if args.once:
            info = self.monitor.get_system_info()
            self.db.insert_system_metrics(info)
            print(json.dumps(asdict(info), indent=2, default=str))
            
            alerts = self.monitor.check_thresholds(info)
            if alerts:
                print("\n🚨 ALERTES:")
                for alert in alerts:
                    print(f"  - {alert}")
        
        elif args.continuous:
            self.monitor.monitor_continuous(args.interval)
    
    def _handle_backup(self, args):
        """Gère les commandes de sauvegarde"""
        if args.create:
            sources = args.sources.split(',') if args.sources else None
            backup_info = self.backup.create_backup(sources, args.destination)
            print(json.dumps(asdict(backup_info), indent=2, default=str))
        
        elif args.cleanup:
            self.backup.cleanup_old_backups()
        
        elif args.verify:
            is_valid = self.backup.verify_backup(args.verify)
            print(f"Sauvegarde {'valide' if is_valid else 'corrompue'}: {args.verify}")
    
    def _handle_cleanup(self, args):
        """Gère les commandes de nettoyage"""
        if args.temp:
            result = self.cleaner.cleanup_temp_files()
            print(json.dumps(result, indent=2))
        
        elif args.logs:
            result = self.cleaner.cleanup_logs()
            print(json.dumps(result, indent=2))
        
        elif args.packages:
            result = self.cleaner.cleanup_package_cache()
            print(json.dumps(result, indent=2))
        
        elif args.full:
            result = self.cleaner.full_cleanup()
            print(json.dumps(result, indent=2))
    
    def _handle_report(self, args):
        """Gère les commandes de rapport"""
        if args.generate:
            report = self.reporter.generate_system_report(args.hours)
            print(json.dumps(report, indent=2, default=str))
        
        elif args.email:
            report = self.reporter.generate_system_report(args.hours)
            success = self.reporter.send_email_report(report)
            print(f"Email {'envoyé' if success else 'non envoyé'}")
    
    def _handle_schedule(self, args):
        """Gère la planification des tâches"""
        if args.setup:
            self._setup_cron_jobs()
        elif args.daemon:
            self._run_scheduler_daemon()
    
    def _handle_info(self, args):
        """Affiche les informations système"""
        info = self.monitor.get_system_info()
        
        if args.detailed:
            print(json.dumps(asdict(info), indent=2, default=str))
        else:
            print(f"🖥️  Système: {info.hostname}")
            print(f"💻 CPU: {info.cpu_percent:.1f}%")
            print(f"🧠 Mémoire: {info.memory_percent:.1f}% ({info.memory_available // 1024 // 1024}MB libre)")
            print(f"⏰ Uptime: {info.uptime}")
            print(f"🔄 Processus: {info.processes_count}")
            
            for mount, usage in info.disk_usage.items():
                print(f"💾 {mount}: {usage['percent']:.1f}% utilisé")
    
    def _setup_cron_jobs(self):
        """Configure les tâches cron automatiques"""
        cron_jobs = [
            "# Monitoring système toutes les 5 minutes",
            "*/5 * * * * /usr/bin/python3 /path/to/sysadmin.py monitor --once >> /var/log/sysadmin-cron.log 2>&1",
            "",
            "# Sauvegarde quotidienne à 2h du matin",
            "0 2 * * * /usr/bin/python3 /path/to/sysadmin.py backup --create >> /var/log/sysadmin-cron.log 2>&1",
            "",
            "# Nettoyage hebdomadaire le dimanche à 3h",
            "0 3 * * 0 /usr/bin/python3 /path/to/sysadmin.py cleanup --full >> /var/log/sysadmin-cron.log 2>&1",
            "",
            "# Rapport quotidien à 8h du matin",
            "0 8 * * * /usr/bin/python3 /path/to/sysadmin.py report --email >> /var/log/sysadmin-cron.log 2>&1",
        ]
        
        cron_content = "\n".join(cron_jobs)
        
        with open('sysadmin.cron', 'w') as f:
            f.write(cron_content)
        
        print("Fichier cron créé: sysadmin.cron")
        print("Pour l'installer: crontab sysadmin.cron")
        print("\nContenu:")
        print(cron_content)
    
    def _run_scheduler_daemon(self):
        """Lance le daemon de planification interne"""
        logger.info("Démarrage du scheduler daemon")
        
        # Planifier les tâches
        schedule.every(5).minutes.do(self._scheduled_monitoring)
        schedule.every().day.at("02:00").do(self._scheduled_backup)
        schedule.every().sunday.at("03:00").do(self._scheduled_cleanup)
        schedule.every().day.at("08:00").do(self._scheduled_report)
        
        print("🕐 Scheduler démarré. Tâches planifiées:")
        print("  - Monitoring: toutes les 5 minutes")
        print("  - Sauvegarde: tous les jours à 2h")
        print("  - Nettoyage: tous les dimanches à 3h")
        print("  - Rapport: tous les jours à 8h")
        print("\nAppuyez sur Ctrl+C pour arrêter")
        
        try:
            while True:
                schedule.run_pending()
                time.sleep(60)  # Vérifier toutes les minutes
        except KeyboardInterrupt:
            logger.info("Scheduler arrêté")
    
    def _scheduled_monitoring(self):
        """Monitoring planifié"""
        try:
            info = self.monitor.get_system_info()
            self.db.insert_system_metrics(info)
            alerts = self.monitor.check_thresholds(info)
            for alert in alerts:
                logger.warning(f"ALERTE: {alert}")
        except Exception as e:
            logger.error(f"Erreur monitoring planifié: {e}")
    
    def _scheduled_backup(self):
        """Sauvegarde planifiée"""
        try:
            backup_info = self.backup.create_backup()
            logger.info(f"Sauvegarde planifiée terminée: {backup_info.backup_id}")
        except Exception as e:
            logger.error(f"Erreur sauvegarde planifiée: {e}")
    
    def _scheduled_cleanup(self):
        """Nettoyage planifié"""
        try:
            result = self.cleaner.full_cleanup()
            logger.info(f"Nettoyage planifié terminé: {result['summary']}")
        except Exception as e:
            logger.error(f"Erreur nettoyage planifié: {e}")
    
    def _scheduled_report(self):
        """Rapport planifié"""
        try:
            report = self.reporter.generate_system_report()
            success = self.reporter.send_email_report(report)
            logger.info(f"Rapport planifié: {'envoyé' if success else 'erreur envoi'}")
        except Exception as e:
            logger.error(f"Erreur rapport planifié: {e}")

if __name__ == "__main__":
    cli = SysAdminCLI()
    cli.run()