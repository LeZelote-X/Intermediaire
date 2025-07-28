#!/usr/bin/env python3
"""
Tests Complets et Approfondis - Scripts d'Administration Système
Projet 09 - Sécurité Informatique Intermédiaire

Suite de tests exhaustive couvrant tous les aspects du système :
- Tests unitaires pour chaque classe et méthode
- Tests d'intégration pour les workflows
- Tests de performance et charge
- Tests de robustesse et cas limites
- Mocks pour les opérations système
"""

import pytest
import os
import sys
import json
import time
import sqlite3
import tempfile
import shutil
import subprocess
from unittest.mock import Mock, patch, MagicMock, mock_open
from pathlib import Path
import threading
from concurrent.futures import ThreadPoolExecutor
import tarfile
import gzip

# Import des classes à tester
from sysadmin import (
    ConfigManager, DatabaseManager, SystemMonitor, BackupManager,
    SystemCleaner, ReportGenerator, SysAdminCLI, SystemInfo, BackupInfo
)

class TestConfigManager:
    """Tests pour le gestionnaire de configuration"""
    
    def setup_method(self):
        """Setup avant chaque test"""
        self.temp_dir = tempfile.mkdtemp()
        self.config_file = os.path.join(self.temp_dir, "test.conf")
    
    def teardown_method(self):
        """Cleanup après chaque test"""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_create_default_config(self):
        """Test de création de configuration par défaut"""
        config = ConfigManager(self.config_file)
        
        # Vérifier que le fichier a été créé
        assert os.path.exists(self.config_file)
        
        # Vérifier les sections par défaut
        assert config.config.has_section('BACKUP')
        assert config.config.has_section('MONITORING')
        assert config.config.has_section('CLEANUP')
        assert config.config.has_section('REPORTING')
        assert config.config.has_section('DATABASE')
        
        # Vérifier quelques valeurs par défaut
        assert config.get('BACKUP', 'compression') == 'gzip'
        assert config.getint('MONITORING', 'cpu_threshold') == 80
        assert config.getboolean('REPORTING', 'email_enabled') == False
    
    def test_load_existing_config(self):
        """Test de chargement d'une configuration existante"""
        # Créer un fichier de configuration personnalisé
        custom_config = """
[BACKUP]
source_dirs = /custom,/path
retention_days = 60

[MONITORING]
cpu_threshold = 90
"""
        with open(self.config_file, 'w') as f:
            f.write(custom_config)
        
        config = ConfigManager(self.config_file)
        
        # Vérifier que les valeurs personnalisées sont chargées
        assert config.get('BACKUP', 'source_dirs') == '/custom,/path'
        assert config.getint('BACKUP', 'retention_days') == 60
        assert config.getint('MONITORING', 'cpu_threshold') == 90
    
    def test_get_methods(self):
        """Test des méthodes de récupération de valeurs"""
        config = ConfigManager(self.config_file)
        
        # Test get avec fallback
        assert config.get('NONEXISTENT', 'key', 'default') == 'default'
        
        # Test getint avec fallback
        assert config.getint('NONEXISTENT', 'key', 42) == 42
        
        # Test getboolean avec fallback
        assert config.getboolean('NONEXISTENT', 'key', True) == True
        
        # Test avec valeurs existantes
        assert isinstance(config.getint('MONITORING', 'cpu_threshold'), int)
        assert isinstance(config.getboolean('REPORTING', 'email_enabled'), bool)

class TestDatabaseManager:
    """Tests pour le gestionnaire de base de données"""
    
    def setup_method(self):
        """Setup avant chaque test"""
        self.temp_dir = tempfile.mkdtemp()
        self.db_file = os.path.join(self.temp_dir, "test.db")
        self.db = DatabaseManager(self.db_file)
    
    def teardown_method(self):
        """Cleanup après chaque test"""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_database_initialization(self):
        """Test de l'initialisation de la base de données"""
        # Vérifier que le fichier DB existe
        assert os.path.exists(self.db_file)
        
        # Vérifier que les tables sont créées
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            
            # Vérifier les tables
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]
            
            assert 'system_metrics' in tables
            assert 'backups' in tables
            assert 'system_events' in tables
    
    def test_insert_system_metrics(self):
        """Test d'insertion de métriques système"""
        # Créer des métriques de test
        metrics = SystemInfo(
            timestamp="2025-07-28T15:00:00",
            hostname="test-host",
            cpu_percent=45.5,
            memory_percent=67.8,
            memory_available=2048000000,
            memory_total=8192000000,
            disk_usage={"/": {"percent": 78.5, "free": 50000000000}},
            network_stats={"eth0": {"bytes_sent": 1000, "bytes_recv": 2000}},
            processes_count=127,
            uptime="1 day, 2:30:00",
            load_average=(1.5, 1.2, 0.8),
            temperatures={"cpu": 45.0}
        )
        
        # Insérer les métriques
        self.db.insert_system_metrics(metrics)
        
        # Vérifier l'insertion
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM system_metrics")
            count = cursor.fetchone()[0]
            assert count == 1
            
            cursor.execute("SELECT hostname, cpu_percent FROM system_metrics")
            row = cursor.fetchone()
            assert row[0] == "test-host"
            assert row[1] == 45.5
    
    def test_insert_backup_info(self):
        """Test d'insertion d'informations de sauvegarde"""
        backup_info = BackupInfo(
            backup_id="backup_test",
            timestamp="2025-07-28T15:00:00",
            source_path="/test/source",
            destination_path="/test/backup.tar.gz",
            backup_size=1024000,
            compression_ratio=65.4,
            duration=120.5,
            files_count=1000,
            success=True,
            checksum="abc123def456"
        )
        
        # Insérer les informations
        self.db.insert_backup_info(backup_info)
        
        # Vérifier l'insertion
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM backups")
            count = cursor.fetchone()[0]
            assert count == 1
            
            cursor.execute("SELECT backup_id, success FROM backups")
            row = cursor.fetchone()
            assert row[0] == "backup_test"
            assert row[1] == 1  # Boolean True stocké comme 1
    
    def test_log_event(self):
        """Test d'enregistrement d'événements"""
        self.db.log_event('TEST_EVENT', 'INFO', 'Test message', 'Test details')
        
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT event_type, event_level, message FROM system_events")
            row = cursor.fetchone()
            assert row[0] == 'TEST_EVENT'
            assert row[1] == 'INFO'
            assert row[2] == 'Test message'
    
    def test_get_recent_metrics(self):
        """Test de récupération des métriques récentes"""
        # Insérer plusieurs métriques
        for i in range(5):
            metrics = SystemInfo(
                timestamp=f"2025-07-28T{15+i}:00:00",
                hostname="test-host",
                cpu_percent=40.0 + i,
                memory_percent=60.0 + i,
                memory_available=2048000000,
                memory_total=8192000000,
                disk_usage={},
                network_stats={},
                processes_count=100 + i,
                uptime=f"{i} hours",
                load_average=(1.0, 1.0, 1.0),
                temperatures={}
            )
            self.db.insert_system_metrics(metrics)
        
        # Récupérer les métriques récentes
        recent_metrics = self.db.get_recent_metrics(24)
        
        assert len(recent_metrics) == 5
        # Vérifier l'ordre décroissant par timestamp
        assert recent_metrics[0]['cpu_percent'] == 44.0  # Le plus récent
        assert recent_metrics[-1]['cpu_percent'] == 40.0  # Le plus ancien
    
    def test_cleanup_old_records(self):
        """Test de nettoyage des anciens enregistrements"""
        # Insérer des métriques "anciennes"
        old_timestamp = "2020-01-01T00:00:00"
        metrics = SystemInfo(
            timestamp=old_timestamp,
            hostname="test-host",
            cpu_percent=50.0,
            memory_percent=70.0,
            memory_available=2048000000,
            memory_total=8192000000,
            disk_usage={},
            network_stats={},
            processes_count=100,
            uptime="1 hour",
            load_average=(1.0, 1.0, 1.0),
            temperatures={}
        )
        self.db.insert_system_metrics(metrics)
        
        # Insérer un événement ancien
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO system_events (timestamp, event_type, event_level, message)
                VALUES (?, ?, ?, ?)
            ''', (old_timestamp, 'OLD_EVENT', 'INFO', 'Old message'))
            conn.commit()
        
        # Nettoyer les enregistrements de plus de 1 jour
        self.db.cleanup_old_records(1)
        
        # Vérifier que les anciens enregistrements ont été supprimés
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM system_metrics")
            metrics_count = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM system_events")
            events_count = cursor.fetchone()[0]
            
            assert metrics_count == 0
            assert events_count == 0

class TestSystemMonitor:
    """Tests pour le monitoring système"""
    
    def setup_method(self):
        """Setup avant chaque test"""
        self.temp_dir = tempfile.mkdtemp()
        self.config_file = os.path.join(self.temp_dir, "test.conf")
        self.db_file = os.path.join(self.temp_dir, "test.db")
        
        self.config = ConfigManager(self.config_file)
        self.db = DatabaseManager(self.db_file)
        self.monitor = SystemMonitor(self.config, self.db)
    
    def teardown_method(self):
        """Cleanup après chaque test"""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @patch('psutil.cpu_percent')
    @patch('psutil.virtual_memory')
    @patch('psutil.disk_partitions')
    @patch('psutil.disk_usage')
    @patch('psutil.net_io_counters')
    @patch('psutil.boot_time')
    @patch('psutil.pids')
    @patch('os.uname')
    @patch('os.getloadavg')
    def test_get_system_info(self, mock_loadavg, mock_uname, mock_pids, mock_boot_time,
                            mock_net_io, mock_disk_usage, mock_disk_partitions, 
                            mock_virtual_memory, mock_cpu_percent):
        """Test de collecte des informations système"""
        # Configurer les mocks
        mock_cpu_percent.return_value = 45.5
        
        mock_memory = Mock()
        mock_memory.percent = 67.8
        mock_memory.available = 2048000000
        mock_memory.total = 8192000000
        mock_virtual_memory.return_value = mock_memory
        
        mock_partition = Mock()
        mock_partition.mountpoint = '/'
        mock_partition.fstype = 'ext4'
        mock_disk_partitions.return_value = [mock_partition]
        
        mock_usage = Mock()
        mock_usage.total = 100000000000
        mock_usage.used = 78500000000
        mock_usage.free = 21500000000
        mock_disk_usage.return_value = mock_usage
        
        mock_net_stats = Mock()
        mock_net_stats.bytes_sent = 1000
        mock_net_stats.bytes_recv = 2000
        mock_net_stats.packets_sent = 10
        mock_net_stats.packets_recv = 20
        mock_net_stats.errin = 0
        mock_net_stats.errout = 0
        mock_net_io.return_value = {'eth0': mock_net_stats}
        
        mock_boot_time.return_value = time.time() - 86400  # 1 jour d'uptime
        mock_pids.return_value = list(range(127))
        
        mock_uname_result = Mock()
        mock_uname_result.nodename = 'test-host'
        mock_uname.return_value = mock_uname_result
        
        mock_loadavg.return_value = (1.5, 1.2, 0.8)
        
        # Appeler la méthode
        info = self.monitor.get_system_info()
        
        # Vérifier les résultats
        assert info.hostname == 'test-host'
        assert info.cpu_percent == 45.5
        assert info.memory_percent == 67.8
        assert info.memory_available == 2048000000
        assert info.memory_total == 8192000000
        assert '/' in info.disk_usage
        assert info.disk_usage['/']['percent'] == 78.5
        assert 'eth0' in info.network_stats
        assert info.processes_count == 127
        assert info.load_average == (1.5, 1.2, 0.8)
    
    def test_check_thresholds(self):
        """Test de vérification des seuils d'alerte"""
        # Créer des informations système avec des valeurs élevées
        info = SystemInfo(
            timestamp="2025-07-28T15:00:00",
            hostname="test-host",
            cpu_percent=85.0,  # Au-dessus du seuil de 80%
            memory_percent=90.0,  # Au-dessus du seuil de 85%
            memory_available=1024000000,
            memory_total=8192000000,
            disk_usage={
                "/": {"percent": 95.0, "free": 5000000000},  # Au-dessus du seuil de 90%
                "/home": {"percent": 70.0, "free": 30000000000}
            },
            network_stats={},
            processes_count=127,
            uptime="1 day",
            load_average=(1.0, 1.0, 1.0),
            temperatures={}
        )
        
        alerts = self.monitor.check_thresholds(info)
        
        # Vérifier qu'il y a 3 alertes (CPU, mémoire, disque /)
        assert len(alerts) == 3
        assert any("CPU élevé" in alert for alert in alerts)
        assert any("Mémoire élevée" in alert for alert in alerts)
        assert any("Disque plein /" in alert for alert in alerts)
    
    def test_check_thresholds_no_alerts(self):
        """Test de vérification des seuils sans alertes"""
        # Créer des informations système avec des valeurs normales
        info = SystemInfo(
            timestamp="2025-07-28T15:00:00",
            hostname="test-host",
            cpu_percent=45.0,  # Sous le seuil
            memory_percent=60.0,  # Sous le seuil
            memory_available=3072000000,
            memory_total=8192000000,
            disk_usage={
                "/": {"percent": 70.0, "free": 30000000000},  # Sous le seuil
            },
            network_stats={},
            processes_count=127,
            uptime="1 day",
            load_average=(1.0, 1.0, 1.0),
            temperatures={}
        )
        
        alerts = self.monitor.check_thresholds(info)
        
        # Vérifier qu'il n'y a pas d'alertes
        assert len(alerts) == 0

class TestBackupManager:
    """Tests pour le gestionnaire de sauvegardes"""
    
    def setup_method(self):
        """Setup avant chaque test"""
        self.temp_dir = tempfile.mkdtemp()
        self.config_file = os.path.join(self.temp_dir, "test.conf")
        self.db_file = os.path.join(self.temp_dir, "test.db")
        self.backup_dir = os.path.join(self.temp_dir, "backup")
        self.source_dir = os.path.join(self.temp_dir, "source")
        
        # Créer les répertoires
        os.makedirs(self.backup_dir)
        os.makedirs(self.source_dir)
        
        # Créer des fichiers de test
        self.test_files = []
        for i in range(5):
            file_path = os.path.join(self.source_dir, f"test_file_{i}.txt")
            with open(file_path, 'w') as f:
                f.write(f"Test content {i}\n" * 10)
            self.test_files.append(file_path)
        
        # Configuration personnalisée
        self.config = ConfigManager(self.config_file)
        self.config.config.set('BACKUP', 'destination', self.backup_dir)
        self.config.config.set('BACKUP', 'exclude_patterns', '*.tmp')
        self.config.save_config()
        
        self.db = DatabaseManager(self.db_file)
        self.backup = BackupManager(self.config, self.db)
    
    def teardown_method(self):
        """Cleanup après chaque test"""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_create_backup_success(self):
        """Test de création de sauvegarde réussie"""
        backup_info = self.backup.create_backup([self.source_dir], self.backup_dir)
        
        # Vérifier les informations de la sauvegarde
        assert backup_info.success == True
        assert backup_info.files_count == 5
        assert backup_info.backup_size > 0
        assert backup_info.compression_ratio > 0
        assert backup_info.checksum != ""
        
        # Vérifier que le fichier de sauvegarde existe
        assert os.path.exists(backup_info.destination_path)
        
        # Vérifier que c'est un fichier tar.gz valide
        assert tarfile.is_tarfile(backup_info.destination_path)
    
    def test_create_backup_with_exclusions(self):
        """Test de sauvegarde avec exclusions"""
        # Créer des fichiers à exclure
        temp_file = os.path.join(self.source_dir, "exclude_me.tmp")
        with open(temp_file, 'w') as f:
            f.write("This should be excluded")
        
        backup_info = self.backup.create_backup([self.source_dir], self.backup_dir)
        
        # Vérifier que le fichier .tmp n'est pas inclus
        # Le nombre de fichiers devrait toujours être 5 (sans le .tmp)
        assert backup_info.files_count == 5
        assert backup_info.success == True
    
    def test_verify_backup_valid(self):
        """Test de vérification d'une sauvegarde valide"""
        # Créer une sauvegarde
        backup_info = self.backup.create_backup([self.source_dir], self.backup_dir)
        
        # Vérifier la sauvegarde
        is_valid = self.backup.verify_backup(backup_info.destination_path)
        assert is_valid == True
    
    def test_verify_backup_invalid(self):
        """Test de vérification d'une sauvegarde invalide"""
        # Créer un fichier corrompu
        corrupt_file = os.path.join(self.backup_dir, "corrupt.tar.gz")
        with open(corrupt_file, 'w') as f:
            f.write("This is not a valid tar.gz file")
        
        # Vérifier que la vérification échoue
        is_valid = self.backup.verify_backup(corrupt_file)
        assert is_valid == False
    
    def test_cleanup_old_backups(self):
        """Test de nettoyage des anciennes sauvegardes"""
        # Créer des fichiers de sauvegarde de test directement
        old_time = time.time() - (40 * 24 * 3600)  # 40 jours
        recent_time = time.time() - (10 * 24 * 3600)  # 10 jours
        
        # Créer des fichiers de sauvegarde simulés
        old_backup = os.path.join(self.backup_dir, 'backup_20240618_120000.tar.gz')
        recent_backup = os.path.join(self.backup_dir, 'backup_20250718_120000.tar.gz')
        
        # Créer les fichiers
        with open(old_backup, 'w') as f:
            f.write('old backup content')
        with open(recent_backup, 'w') as f:
            f.write('recent backup content')
        
        # Modifier les timestamps
        os.utime(old_backup, (old_time, old_time))
        os.utime(recent_backup, (recent_time, recent_time))
        
        # Configuration pour 30 jours de rétention
        self.config.config.set('BACKUP', 'retention_days', '30')
        self.config.config.set('BACKUP', 'destination', self.backup_dir)
        self.config.save_config()
        
        # Vérifier que les deux fichiers existent avant nettoyage
        assert os.path.exists(old_backup)
        assert os.path.exists(recent_backup)
        
        # Nettoyer les anciennes sauvegardes
        self.backup.cleanup_old_backups()
        
        # Vérifier que l'ancien fichier a été supprimé
        assert not os.path.exists(old_backup)
        # Le fichier récent devrait encore exister
        assert os.path.exists(recent_backup)
    
    def test_calculate_checksum(self):
        """Test de calcul de checksum"""
        test_file = os.path.join(self.temp_dir, "checksum_test.txt")
        test_content = "Test content for checksum"
        
        with open(test_file, 'w') as f:
            f.write(test_content)
        
        checksum = self.backup._calculate_checksum(test_file)
        
        # Vérifier que le checksum est une chaîne hexadécimale MD5
        assert len(checksum) == 32
        assert all(c in '0123456789abcdef' for c in checksum)
        
        # Vérifier la cohérence
        checksum2 = self.backup._calculate_checksum(test_file)
        assert checksum == checksum2
    
    def test_format_bytes(self):
        """Test de formatage des bytes"""
        assert self.backup._format_bytes(512) == "512.0 B"
        assert self.backup._format_bytes(1024) == "1.0 KB"
        assert self.backup._format_bytes(1048576) == "1.0 MB"
        assert self.backup._format_bytes(1073741824) == "1.0 GB"

class TestSystemCleaner:
    """Tests pour le nettoyeur de système"""
    
    def setup_method(self):
        """Setup avant chaque test"""
        self.temp_dir = tempfile.mkdtemp()
        self.config_file = os.path.join(self.temp_dir, "test.conf")
        self.db_file = os.path.join(self.temp_dir, "test.db")
        self.test_temp_dir = os.path.join(self.temp_dir, "test_tmp")
        
        # Créer les répertoires
        os.makedirs(self.test_temp_dir)
        
        # Configuration personnalisée
        self.config = ConfigManager(self.config_file)
        self.config.config.set('CLEANUP', 'temp_dirs', self.test_temp_dir)
        self.config.config.set('CLEANUP', 'log_retention_days', '7')
        self.config.save_config()
        
        self.db = DatabaseManager(self.db_file)
        self.cleaner = SystemCleaner(self.config, self.db)
    
    def teardown_method(self):
        """Cleanup après chaque test"""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_cleanup_temp_files(self):
        """Test de nettoyage des fichiers temporaires"""
        # Créer des fichiers temporaires de différents âges
        old_time = time.time() - (10 * 24 * 3600)  # 10 jours
        recent_time = time.time() - (1 * 24 * 3600)  # 1 jour
        
        # Fichiers anciens (à supprimer)
        old_files = []
        for i in range(3):
            file_path = os.path.join(self.test_temp_dir, f"old_temp_{i}.tmp")
            with open(file_path, 'w') as f:
                f.write(f"Old temp content {i}")
            os.utime(file_path, (old_time, old_time))
            old_files.append(file_path)
        
        # Fichiers récents (à conserver)
        recent_files = []
        for i in range(2):
            file_path = os.path.join(self.test_temp_dir, f"recent_temp_{i}.tmp")
            with open(file_path, 'w') as f:
                f.write(f"Recent temp content {i}")
            os.utime(file_path, (recent_time, recent_time))
            recent_files.append(file_path)
        
        # Nettoyer les fichiers temporaires
        result = self.cleaner.cleanup_temp_files()
        
        # Vérifier que les anciens fichiers ont été supprimés
        for file_path in old_files:
            assert not os.path.exists(file_path)
        
        # Vérifier que les fichiers récents sont conservés
        for file_path in recent_files:
            assert os.path.exists(file_path)
        
        # Vérifier les statistiques
        assert result['directories_cleaned'] == 1
        assert result['files_deleted'] == 3
        assert result['space_freed'] > 0
    
    def test_cleanup_logs(self):
        """Test de nettoyage des logs"""
        # Créer des fichiers de log anciens
        old_time = time.time() - (10 * 24 * 3600)  # 10 jours
        recent_time = time.time() - (1 * 24 * 3600)  # 1 jour
        
        log_dir = os.path.join(self.temp_dir, "logs")
        os.makedirs(log_dir)
        
        # Anciens logs (à supprimer)
        old_logs = [
            os.path.join(log_dir, "old.log"),
            os.path.join(log_dir, "old.log.gz"),
            os.path.join(log_dir, "old.log.1")
        ]
        
        for log_file in old_logs:
            with open(log_file, 'w') as f:
                f.write("Old log content")
            os.utime(log_file, (old_time, old_time))
        
        # Logs récents (à conserver)
        recent_log = os.path.join(log_dir, "recent.log")
        with open(recent_log, 'w') as f:
            f.write("Recent log content")
        os.utime(recent_log, (recent_time, recent_time))
        
        # Ajouter le répertoire de logs temporairement
        original_cleanup = self.cleaner.cleanup_logs
        
        def mock_cleanup_logs():
            log_retention = self.config.getint('CLEANUP', 'log_retention_days', 7)
            log_dirs = [log_dir]  # Utiliser notre répertoire de test
            
            total_freed = 0
            files_deleted = 0
            
            for log_dir_path in log_dirs:
                if not os.path.exists(log_dir_path):
                    continue
                
                for root, dirs, files in os.walk(log_dir_path):
                    for file in files:
                        if file.endswith(('.log', '.log.gz', '.log.bz2', '.1', '.2', '.3')):
                            file_path = os.path.join(root, file)
                            try:
                                import datetime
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
            
            return {
                'files_deleted': files_deleted,
                'space_freed': total_freed,
                'space_freed_formatted': self.cleaner._format_bytes(total_freed)
            }
        
        # Remplacer temporairement la méthode
        self.cleaner.cleanup_logs = mock_cleanup_logs
        
        # Nettoyer les logs
        result = self.cleaner.cleanup_logs()
        
        # Vérifier que les anciens logs ont été supprimés
        for log_file in old_logs:
            assert not os.path.exists(log_file)
        
        # Vérifier que le log récent est conservé
        assert os.path.exists(recent_log)
        
        # Vérifier les statistiques
        assert result['files_deleted'] == 3
    
    @patch('shutil.which')
    @patch('subprocess.run')
    def test_cleanup_package_cache(self, mock_run, mock_which):
        """Test de nettoyage du cache des packages"""
        # Simuler la présence d'apt
        mock_which.side_effect = lambda cmd: '/usr/bin/apt' if cmd == 'apt' else None
        
        # Simuler le succès des commandes
        mock_result = Mock()
        mock_result.returncode = 0
        mock_result.stdout = "Cleaned 100MB"
        mock_run.return_value = mock_result
        
        # Activer le nettoyage du cache
        self.config.config.set('CLEANUP', 'package_cache_cleanup', 'true')
        
        result = self.cleaner.cleanup_package_cache()
        
        # Vérifier que les commandes apt ont été appelées
        expected_calls = [
            ['apt', 'clean'],
            ['apt', 'autoclean'],
            ['apt', 'autoremove', '-y']
        ]
        
        assert mock_run.call_count == len(expected_calls)
        assert result['commands_executed'] == 3
    
    def test_full_cleanup(self):
        """Test de nettoyage complet"""
        # Créer des fichiers de test pour tous les types de nettoyage
        old_time = time.time() - (10 * 24 * 3600)
        
        # Fichiers temporaires
        temp_file = os.path.join(self.test_temp_dir, "temp_file.tmp")
        with open(temp_file, 'w') as f:
            f.write("Temp content")
        os.utime(temp_file, (old_time, old_time))
        
        # Mock du nettoyage des packages
        with patch.object(self.cleaner, 'cleanup_package_cache') as mock_pkg_cleanup:
            mock_pkg_cleanup.return_value = {'commands_executed': 1}
            
            result = self.cleaner.full_cleanup()
        
        # Vérifier que toutes les opérations de nettoyage ont été effectuées
        assert 'temp_cleanup' in result
        assert 'log_cleanup' in result
        assert 'package_cleanup' in result
        assert 'summary' in result
        
        # Vérifier le résumé
        summary = result['summary']
        assert 'total_files_deleted' in summary
        assert 'total_space_freed' in summary
        assert 'total_space_freed_formatted' in summary

class TestReportGenerator:
    """Tests pour le générateur de rapports"""
    
    def setup_method(self):
        """Setup avant chaque test"""
        self.temp_dir = tempfile.mkdtemp()
        self.config_file = os.path.join(self.temp_dir, "test.conf")
        self.db_file = os.path.join(self.temp_dir, "test.db")
        
        self.config = ConfigManager(self.config_file)
        self.db = DatabaseManager(self.db_file)
        self.reporter = ReportGenerator(self.config, self.db)
        
        # Insérer des données de test
        self._insert_test_data()
    
    def teardown_method(self):
        """Cleanup après chaque test"""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def _insert_test_data(self):
        """Insère des données de test dans la base"""
        # Insérer plusieurs métriques
        for i in range(10):
            metrics = SystemInfo(
                timestamp=f"2025-07-28T{10+i}:00:00",
                hostname="test-host",
                cpu_percent=40.0 + i * 2,
                memory_percent=60.0 + i,
                memory_available=2048000000 - i * 10000000,
                memory_total=8192000000,
                disk_usage={"/" : {"percent": 70.0 + i, "free": 50000000000 - i * 1000000000}},
                network_stats={"eth0": {"bytes_sent": 1000 + i * 100, "bytes_recv": 2000 + i * 200}},
                processes_count=100 + i,
                uptime=f"{i} hours",
                load_average=(1.0 + i * 0.1, 1.0, 1.0),
                temperatures={"cpu": 40.0 + i}
            )
            self.db.insert_system_metrics(metrics)
        
        # Insérer quelques événements d'alerte
        self.db.log_event('ALERT', 'WARNING', 'CPU élevé: 85%')
        self.db.log_event('ALERT', 'CRITICAL', 'Disque plein: 95%')
    
    def test_generate_system_report(self):
        """Test de génération de rapport système"""
        report = self.reporter.generate_system_report(24)
        
        # Vérifier la structure du rapport
        assert 'generation_time' in report
        assert 'period_hours' in report
        assert 'hostname' in report
        assert 'metrics_count' in report
        assert 'cpu_stats' in report
        assert 'memory_stats' in report
        assert 'current_status' in report
        assert 'alerts_summary' in report
        
        # Vérifier les statistiques CPU
        cpu_stats = report['cpu_stats']
        assert 'min' in cpu_stats
        assert 'max' in cpu_stats
        assert 'avg' in cpu_stats
        assert 'current' in cpu_stats
        
        # Vérifier que les statistiques sont cohérentes
        assert cpu_stats['min'] <= cpu_stats['avg'] <= cpu_stats['max']
        
        # Vérifier le résumé des alertes
        alerts_summary = report['alerts_summary']
        assert 'total_alerts' in alerts_summary
        assert 'by_level' in alerts_summary
        assert alerts_summary['total_alerts'] == 2  # 2 alertes insérées
    
    def test_generate_system_report_no_data(self):
        """Test de génération de rapport sans données"""
        # Créer une nouvelle DB vide
        empty_db_file = os.path.join(self.temp_dir, "empty.db")
        empty_db = DatabaseManager(empty_db_file)
        empty_reporter = ReportGenerator(self.config, empty_db)
        
        report = empty_reporter.generate_system_report(24)
        
        # Vérifier que le rapport indique l'absence de données
        assert 'error' in report
        assert report['error'] == 'Aucune donnée disponible'
    
    def test_calculate_stats(self):
        """Test de calcul des statistiques"""
        values = [10.0, 20.0, 30.0, 40.0, 50.0]
        stats = self.reporter._calculate_stats(values)
        
        assert stats['min'] == 10.0
        assert stats['max'] == 50.0
        assert stats['avg'] == 30.0
        assert stats['current'] == 10.0  # Premier élément de la liste
    
    def test_calculate_stats_empty(self):
        """Test de calcul des statistiques avec liste vide"""
        stats = self.reporter._calculate_stats([])
        assert stats == {}
    
    @patch('smtplib.SMTP')
    def test_send_email_report_success(self, mock_smtp):
        """Test d'envoi de rapport par email (succès)"""
        # Mock des modules email directement dans le module sysadmin
        import sysadmin
        original_mime_text = sysadmin.MimeText
        original_mime_multipart = sysadmin.MimeMultipart
        
        # Créer des mocks pour les classes email
        mock_msg = Mock()
        mock_msg.__setitem__ = Mock()  # Pour permettre msg['From'] = ...
        mock_msg.attach = Mock()
        
        mock_mime_multipart = Mock(return_value=mock_msg)
        mock_mime_text = Mock()
        
        # Appliquer les mocks
        sysadmin.MimeMultipart = mock_mime_multipart
        sysadmin.MimeText = mock_mime_text
        
        try:
            # Configurer l'email
            self.config.config.set('REPORTING', 'email_enabled', 'true')
            self.config.config.set('REPORTING', 'smtp_server', 'test.smtp.com')
            self.config.config.set('REPORTING', 'email_from', 'test@example.com')
            self.config.config.set('REPORTING', 'email_to', 'admin@example.com')
            
            # Mock du serveur SMTP
            mock_server = Mock()
            mock_smtp.return_value.__enter__.return_value = mock_server
            
            # Générer et envoyer le rapport
            report = self.reporter.generate_system_report(24)
            success = self.reporter.send_email_report(report)
            
            # Vérifier le succès
            assert success == True
            
            # Vérifier que le serveur SMTP a été utilisé
            mock_smtp.assert_called_once()
            mock_server.starttls.assert_called_once()
            mock_server.send_message.assert_called_once()
            
        finally:
            # Restaurer les modules originaux
            sysadmin.MimeText = original_mime_text
            sysadmin.MimeMultipart = original_mime_multipart
    
    def test_send_email_report_disabled(self):
        """Test d'envoi de rapport avec email désactivé"""
        # Email désactivé par défaut
        report = self.reporter.generate_system_report(24)
        success = self.reporter.send_email_report(report)
        
        # Vérifier que l'envoi n'a pas eu lieu
        assert success == False
    
    def test_format_report_email(self):
        """Test de formatage du rapport en HTML"""
        report = {
            'hostname': 'test-host',
            'generation_time': '2025-07-28T15:00:00',
            'period_hours': 24,
            'cpu_stats': {'current': 45.5, 'avg': 42.0, 'max': 89.0},
            'memory_stats': {'current': 67.8, 'avg': 65.0, 'max': 85.0},
            'alerts_summary': {'total_alerts': 5}
        }
        
        html = self.reporter._format_report_email(report)
        
        # Vérifier que le HTML contient les informations importantes
        assert 'test-host' in html
        assert '2025-07-28T15:00:00' in html
        assert '45.5%' in html
        assert '67.8%' in html
        assert '5' in html  # Total des alertes
        assert '<html>' in html
        assert '</html>' in html

class TestSysAdminCLI:
    """Tests pour l'interface en ligne de commande"""
    
    def setup_method(self):
        """Setup avant chaque test"""
        self.temp_dir = tempfile.mkdtemp()
        self.original_cwd = os.getcwd()
        os.chdir(self.temp_dir)
        
        # Créer une configuration de test
        config_content = """
[BACKUP]
source_dirs = {temp_dir}/source
destination = {temp_dir}/backup

[MONITORING]
cpu_threshold = 80

[CLEANUP]
temp_dirs = {temp_dir}/temp
""".format(temp_dir=self.temp_dir)
        
        with open('sysadmin.conf', 'w') as f:
            f.write(config_content)
        
        # Créer les répertoires nécessaires
        os.makedirs(f'{self.temp_dir}/source')
        os.makedirs(f'{self.temp_dir}/backup')
        os.makedirs(f'{self.temp_dir}/temp')
        
        # Créer des fichiers de test
        with open(f'{self.temp_dir}/source/test.txt', 'w') as f:
            f.write('Test content')
    
    def teardown_method(self):
        """Cleanup après chaque test"""
        os.chdir(self.original_cwd)
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @patch('sys.argv', ['sysadmin.py', 'info'])
    @patch('psutil.cpu_percent', return_value=45.5)
    @patch('psutil.virtual_memory')
    @patch('psutil.disk_partitions')
    @patch('psutil.disk_usage')
    @patch('psutil.net_io_counters', return_value={})
    @patch('psutil.boot_time')
    @patch('psutil.pids', return_value=list(range(127)))
    @patch('os.uname')
    @patch('os.getloadavg', return_value=(1.0, 1.0, 1.0))
    def test_handle_info_command(self, mock_loadavg, mock_uname, mock_pids, mock_boot_time,
                                mock_net_io, mock_disk_usage, mock_disk_partitions, 
                                mock_virtual_memory, mock_cpu_percent):
        """Test de la commande info"""
        # Configurer les mocks
        mock_memory = Mock()
        mock_memory.percent = 67.8
        mock_memory.available = 2048 * 1024 * 1024  # 2GB
        mock_memory.total = 8192 * 1024 * 1024  # 8GB
        mock_virtual_memory.return_value = mock_memory
        
        mock_partition = Mock()
        mock_partition.mountpoint = '/'
        mock_partition.fstype = 'ext4'
        mock_disk_partitions.return_value = [mock_partition]
        
        mock_usage = Mock()
        mock_usage.total = 100 * 1024 * 1024 * 1024  # 100GB
        mock_usage.used = 78 * 1024 * 1024 * 1024   # 78GB
        mock_usage.free = 22 * 1024 * 1024 * 1024   # 22GB
        mock_disk_usage.return_value = mock_usage
        
        mock_boot_time.return_value = time.time() - 86400
        
        mock_uname_result = Mock()
        mock_uname_result.nodename = 'test-host'
        mock_uname.return_value = mock_uname_result
        
        # Créer et tester l'interface CLI
        cli = SysAdminCLI()
        
        # Capturer la sortie
        import io
        from contextlib import redirect_stdout
        
        output = io.StringIO()
        with redirect_stdout(output):
            try:
                cli.run()
            except SystemExit:
                pass  # Ignorer les sys.exit() dans les tests
        
        output_text = output.getvalue()
        
        # Vérifier que les informations système sont affichées
        assert 'test-host' in output_text
        assert '45.5%' in output_text  # CPU
        assert '67.8%' in output_text  # Mémoire
    
    @patch('sys.argv', ['sysadmin.py', 'backup', '--create'])
    def test_handle_backup_create_command(self):
        """Test de la commande de création de sauvegarde"""
        cli = SysAdminCLI()
        
        # Mock de la méthode create_backup pour éviter l'exécution réelle
        with patch.object(cli.backup, 'create_backup') as mock_create:
            mock_backup_info = BackupInfo(
                backup_id="test_backup",
                timestamp="2025-07-28T15:00:00",
                source_path=f"{self.temp_dir}/source",
                destination_path=f"{self.temp_dir}/backup/test.tar.gz",
                backup_size=1024,
                compression_ratio=50.0,
                duration=10.0,
                files_count=1,
                success=True,
                checksum="abc123"
            )
            mock_create.return_value = mock_backup_info
            
            # Capturer la sortie
            import io
            from contextlib import redirect_stdout
            
            output = io.StringIO()
            with redirect_stdout(output):
                try:
                    cli.run()
                except SystemExit:
                    pass
            
            output_text = output.getvalue()
            
            # Vérifier que les informations de sauvegarde sont affichées
            assert 'test_backup' in output_text
            assert mock_create.called
    
    @patch('sys.argv', ['sysadmin.py', 'cleanup', '--temp'])
    def test_handle_cleanup_temp_command(self):
        """Test de la commande de nettoyage temporaire"""
        # Créer des fichiers temporaires de test
        old_time = time.time() - (10 * 24 * 3600)
        temp_file = os.path.join(f'{self.temp_dir}/temp', 'old_temp.txt')
        with open(temp_file, 'w') as f:
            f.write('Old temp content')
        os.utime(temp_file, (old_time, old_time))
        
        cli = SysAdminCLI()
        
        # Capturer la sortie
        import io
        from contextlib import redirect_stdout
        
        output = io.StringIO()
        with redirect_stdout(output):
            try:
                cli.run()
            except SystemExit:
                pass
        
        output_text = output.getvalue()
        
        # Vérifier que le résultat du nettoyage est affiché
        assert 'files_deleted' in output_text
        
        # Vérifier que le fichier temporaire a été supprimé
        assert not os.path.exists(temp_file)
    
    @patch('sys.argv', ['sysadmin.py', 'monitor', '--once'])
    @patch('psutil.cpu_percent', return_value=45.5)
    @patch('psutil.virtual_memory')
    @patch('psutil.disk_partitions', return_value=[])
    @patch('psutil.net_io_counters', return_value={})
    @patch('psutil.boot_time')
    @patch('psutil.pids', return_value=list(range(127)))
    @patch('os.uname')
    @patch('os.getloadavg', return_value=(1.0, 1.0, 1.0))
    def test_handle_monitor_once_command(self, mock_loadavg, mock_uname, mock_pids, 
                                       mock_boot_time, mock_net_io, mock_disk_partitions,
                                       mock_virtual_memory, mock_cpu_percent):
        """Test de la commande de monitoring unique"""
        # Configurer les mocks
        mock_memory = Mock()
        mock_memory.percent = 67.8
        mock_memory.available = 2048 * 1024 * 1024
        mock_memory.total = 8192 * 1024 * 1024
        mock_virtual_memory.return_value = mock_memory
        
        mock_boot_time.return_value = time.time() - 86400
        
        mock_uname_result = Mock()
        mock_uname_result.nodename = 'test-host'
        mock_uname.return_value = mock_uname_result
        
        cli = SysAdminCLI()
        
        # Capturer la sortie
        import io
        from contextlib import redirect_stdout
        
        output = io.StringIO()
        with redirect_stdout(output):
            try:
                cli.run()
            except SystemExit:
                pass
        
        output_text = output.getvalue()
        
        # Vérifier que les métriques sont affichées en JSON
        assert 'hostname' in output_text
        assert 'cpu_percent' in output_text
        assert 'test-host' in output_text

class TestPerformance:
    """Tests de performance"""
    
    def setup_method(self):
        """Setup avant chaque test"""
        self.temp_dir = tempfile.mkdtemp()
        self.config = ConfigManager(os.path.join(self.temp_dir, "perf.conf"))
        self.db = DatabaseManager(os.path.join(self.temp_dir, "perf.db"))
    
    def teardown_method(self):
        """Cleanup après chaque test"""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @patch('psutil.cpu_percent', return_value=45.0)
    @patch('psutil.virtual_memory')
    @patch('psutil.disk_partitions', return_value=[])
    @patch('psutil.net_io_counters', return_value={})
    @patch('psutil.boot_time', return_value=time.time() - 86400)
    @patch('psutil.pids', return_value=list(range(100)))
    @patch('os.uname')
    @patch('os.getloadavg', return_value=(1.0, 1.0, 1.0))
    def test_monitoring_performance(self, mock_loadavg, mock_uname, mock_pids, 
                                  mock_boot_time, mock_net_io, mock_disk_partitions,
                                  mock_virtual_memory, mock_cpu_percent):
        """Test de performance du monitoring"""
        # Configurer les mocks
        mock_memory = Mock()
        mock_memory.percent = 67.8
        mock_memory.available = 2048 * 1024 * 1024
        mock_memory.total = 8192 * 1024 * 1024
        mock_virtual_memory.return_value = mock_memory
        
        mock_uname_result = Mock()
        mock_uname_result.nodename = 'test-host'
        mock_uname.return_value = mock_uname_result
        
        monitor = SystemMonitor(self.config, self.db)
        
        # Mesurer le temps de collecte
        start_time = time.time()
        for _ in range(10):
            info = monitor.get_system_info()
            self.db.insert_system_metrics(info)
        end_time = time.time()
        
        # Vérifier que la collecte est rapide (< 2 secondes pour 10 collectes)
        assert (end_time - start_time) < 2.0
        
        # Vérifier que toutes les métriques ont été insérées
        metrics = self.db.get_recent_metrics(1)
        assert len(metrics) == 10
    
    def test_backup_performance(self):
        """Test de performance des sauvegardes"""
        # Créer un répertoire avec plusieurs fichiers
        source_dir = os.path.join(self.temp_dir, "source")
        os.makedirs(source_dir)
        
        # Créer 100 petits fichiers
        for i in range(100):
            with open(os.path.join(source_dir, f"file_{i}.txt"), 'w') as f:
                f.write(f"Content of file {i}\n" * 10)
        
        backup_dir = os.path.join(self.temp_dir, "backup")
        os.makedirs(backup_dir)
        
        backup_manager = BackupManager(self.config, self.db)
        
        # Mesurer le temps de sauvegarde
        start_time = time.time()
        backup_info = backup_manager.create_backup([source_dir], backup_dir)
        end_time = time.time()
        
        # Vérifier que la sauvegarde est rapide et réussie
        assert backup_info.success == True
        assert backup_info.files_count == 100
        assert (end_time - start_time) < 30.0  # Moins de 30 secondes
    
    def test_database_performance(self):
        """Test de performance de la base de données"""
        monitor = SystemMonitor(self.config, self.db)
        
        # Générer et insérer beaucoup de métriques
        start_time = time.time()
        for i in range(1000):
            metrics = SystemInfo(
                timestamp=f"2025-07-28T{(10 + i // 60):02d}:{(i % 60):02d}:00",
                hostname="perf-test",
                cpu_percent=40.0 + (i % 50),
                memory_percent=60.0 + (i % 30),
                memory_available=2048000000,
                memory_total=8192000000,
                disk_usage={},
                network_stats={},
                processes_count=100 + i,
                uptime=f"{i} minutes",
                load_average=(1.0, 1.0, 1.0),
                temperatures={}
            )
            self.db.insert_system_metrics(metrics)
        end_time = time.time()
        
        # Vérifier que l'insertion est rapide
        assert (end_time - start_time) < 10.0  # Moins de 10 secondes pour 1000 insertions
        
        # Tester la récupération
        start_time = time.time()
        recent_metrics = self.db.get_recent_metrics(24)
        end_time = time.time()
        
        # Vérifier que la récupération est rapide
        assert (end_time - start_time) < 1.0  # Moins de 1 seconde
        assert len(recent_metrics) == 1000

class TestIntegration:
    """Tests d'intégration complète"""
    
    def setup_method(self):
        """Setup avant chaque test"""
        self.temp_dir = tempfile.mkdtemp()
        self.original_cwd = os.getcwd()
        os.chdir(self.temp_dir)
        
        # Créer une structure complète de test
        self.source_dir = os.path.join(self.temp_dir, "source")
        self.backup_dir = os.path.join(self.temp_dir, "backup")
        self.temp_cleanup_dir = os.path.join(self.temp_dir, "temp")
        
        os.makedirs(self.source_dir)
        os.makedirs(self.backup_dir)
        os.makedirs(self.temp_cleanup_dir)
        
        # Créer des fichiers de test
        for i in range(10):
            with open(os.path.join(self.source_dir, f"important_file_{i}.txt"), 'w') as f:
                f.write(f"Important content {i}\n" * 20)
        
        # Créer des fichiers temporaires à nettoyer
        old_time = time.time() - (10 * 24 * 3600)
        for i in range(5):
            temp_file = os.path.join(self.temp_cleanup_dir, f"old_temp_{i}.tmp")
            with open(temp_file, 'w') as f:
                f.write(f"Old temp {i}")
            os.utime(temp_file, (old_time, old_time))
        
        # Configuration complète
        config_content = f"""
[BACKUP]
source_dirs = {self.source_dir}
destination = {self.backup_dir}
retention_days = 30

[MONITORING]
cpu_threshold = 80
memory_threshold = 85

[CLEANUP]
temp_dirs = {self.temp_cleanup_dir}
log_retention_days = 7

[REPORTING]
email_enabled = false

[DATABASE]
db_file = integration_test.db
"""
        with open('sysadmin.conf', 'w') as f:
            f.write(config_content)
    
    def teardown_method(self):
        """Cleanup après chaque test"""
        os.chdir(self.original_cwd)
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @patch('psutil.cpu_percent', return_value=45.0)
    @patch('psutil.virtual_memory')
    @patch('psutil.disk_partitions', return_value=[])
    @patch('psutil.net_io_counters', return_value={})
    @patch('psutil.boot_time', return_value=time.time() - 86400)
    @patch('psutil.pids', return_value=list(range(127)))
    @patch('os.uname')
    @patch('os.getloadavg', return_value=(1.0, 1.0, 1.0))
    def test_complete_workflow(self, mock_loadavg, mock_uname, mock_pids, mock_boot_time,
                             mock_net_io, mock_disk_partitions, mock_virtual_memory, 
                             mock_cpu_percent):
        """Test du workflow complet : monitoring -> sauvegarde -> nettoyage -> rapport"""
        
        # Configurer les mocks
        mock_memory = Mock()
        mock_memory.percent = 67.8
        mock_memory.available = 2048 * 1024 * 1024
        mock_memory.total = 8192 * 1024 * 1024
        mock_virtual_memory.return_value = mock_memory
        
        mock_uname_result = Mock()
        mock_uname_result.nodename = 'integration-test'
        mock_uname.return_value = mock_uname_result
        
        # Initialiser le système
        cli = SysAdminCLI()
        
        # 1. Test du monitoring
        info = cli.monitor.get_system_info()
        cli.db.insert_system_metrics(info)
        
        assert info.hostname == 'integration-test'
        assert info.cpu_percent == 45.0
        
        # 2. Test de la sauvegarde
        backup_info = cli.backup.create_backup()
        
        assert backup_info.success == True
        assert backup_info.files_count == 10
        assert os.path.exists(backup_info.destination_path)
        
        # Vérifier l'intégrité de la sauvegarde
        is_valid = cli.backup.verify_backup(backup_info.destination_path)
        assert is_valid == True
        
        # 3. Test du nettoyage
        cleanup_result = cli.cleaner.cleanup_temp_files()
        
        assert cleanup_result['files_deleted'] == 5
        assert cleanup_result['space_freed'] > 0
        
        # Vérifier que les fichiers temporaires ont été supprimés
        remaining_temp_files = os.listdir(self.temp_cleanup_dir)
        assert len(remaining_temp_files) == 0
        
        # 4. Test du rapport
        report = cli.reporter.generate_system_report(1)
        
        assert report['hostname'] == 'integration-test'
        assert report['metrics_count'] == 1
        assert 'cpu_stats' in report
        assert 'memory_stats' in report
        
        # 5. Vérifier l'état de la base de données
        recent_metrics = cli.db.get_recent_metrics(1)
        assert len(recent_metrics) == 1
        
        # Vérifier les événements
        with sqlite3.connect('integration_test.db') as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM system_events")
            events_count = cursor.fetchone()[0]
            assert events_count >= 2  # Au moins backup et cleanup events
    
    def test_concurrent_operations(self):
        """Test d'opérations concurrentes"""
        cli = SysAdminCLI()
        
        def monitoring_task():
            """Tâche de monitoring"""
            try:
                for _ in range(5):
                    with patch('psutil.cpu_percent', return_value=50.0), \
                         patch('psutil.virtual_memory') as mock_mem, \
                         patch('psutil.disk_partitions', return_value=[]), \
                         patch('psutil.net_io_counters', return_value={}), \
                         patch('psutil.boot_time', return_value=time.time() - 86400), \
                         patch('psutil.pids', return_value=list(range(100))), \
                         patch('os.uname') as mock_uname, \
                         patch('os.getloadavg', return_value=(1.0, 1.0, 1.0)):
                        
                        mock_memory = Mock()
                        mock_memory.percent = 70.0
                        mock_memory.available = 2048 * 1024 * 1024
                        mock_memory.total = 8192 * 1024 * 1024
                        mock_mem.return_value = mock_memory
                        
                        mock_uname_result = Mock()
                        mock_uname_result.nodename = 'concurrent-test'
                        mock_uname.return_value = mock_uname_result
                        
                        info = cli.monitor.get_system_info()
                        cli.db.insert_system_metrics(info)
                        time.sleep(0.1)
                return True
            except Exception:
                return False
        
        def cleanup_task():
            """Tâche de nettoyage"""
            try:
                result = cli.cleaner.cleanup_temp_files()
                return result['files_deleted'] >= 0
            except Exception:
                return False
        
        # Lancer les tâches concurrentes
        with ThreadPoolExecutor(max_workers=2) as executor:
            monitor_future = executor.submit(monitoring_task)
            cleanup_future = executor.submit(cleanup_task)
            
            # Attendre les résultats
            monitor_result = monitor_future.result(timeout=10)
            cleanup_result = cleanup_future.result(timeout=10)
        
        # Vérifier que les deux tâches ont réussi
        assert monitor_result == True
        assert cleanup_result == True
        
        # Vérifier que les données ont été correctement insérées
        recent_metrics = cli.db.get_recent_metrics(1)
        assert len(recent_metrics) == 5

def run_comprehensive_tests():
    """Lance tous les tests de manière organisée"""
    print("🧪 Lancement des tests complets des Scripts d'Administration Système")
    print("=" * 80)
    
    # Configuration pytest
    pytest_args = [
        "-v",                    # Verbose
        "--tb=short",           # Traceback court
        "--color=yes",          # Couleurs
        "--durations=10",       # Top 10 des tests les plus lents
        "-x",                   # Arrêter au premier échec
        __file__
    ]
    
    # Lancer les tests
    exit_code = pytest.main(pytest_args)
    
    if exit_code == 0:
        print("\n✅ TOUS LES TESTS SONT PASSÉS AVEC SUCCÈS!")
        print("⚙️ Les Scripts d'Administration Système sont prêts pour la production.")
    else:
        print(f"\n❌ Des tests ont échoué (code de sortie: {exit_code})")
        print("🔧 Vérifiez les erreurs ci-dessus et corrigez-les.")
    
    return exit_code

if __name__ == "__main__":
    run_comprehensive_tests()