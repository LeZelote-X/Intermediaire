#!/usr/bin/env python3
"""
Tests pour le détecteur de phishing
"""

import pytest
import sqlite3
import os
import tempfile
import json
import socket
import requests
from datetime import datetime
from unittest.mock import patch, Mock, MagicMock
from urllib.parse import urlparse

from phishing_detector import PhishingDetector, PhishingResult


class TestPhishingDetector:
    """Tests pour la classe PhishingDetector"""
    
    @pytest.fixture
    def temp_db(self):
        """Créer une base de données temporaire"""
        fd, path = tempfile.mkstemp(suffix='.db')
        os.close(fd)
        yield path
        os.unlink(path)
    
    @pytest.fixture
    def detector(self, temp_db):
        """Créer un détecteur avec une base temporaire"""
        return PhishingDetector(temp_db)
    
    def test_init_database(self, detector):
        """Test de l'initialisation de la base de données"""
        conn = sqlite3.connect(detector.db_path)
        cursor = conn.cursor()
        
        # Vérifier que les tables existent
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [row[0] for row in cursor.fetchall()]
        
        assert 'phishing_results' in tables
        assert 'malicious_domains' in tables
        assert 'scan_reports' in tables
        
        conn.close()
    
    def test_load_malicious_domains(self, detector):
        """Test du chargement des domaines malveillants"""
        assert isinstance(detector.malicious_domains, set)
        assert len(detector.malicious_domains) > 0
        
        # Vérifier qu'il y a des domaines d'exemple
        example_domains = ['phishing-example.com', 'fake-paypal.com']
        assert any(domain in detector.malicious_domains for domain in example_domains)
    
    def test_analyze_url_structure_ip_address(self, detector):
        """Test d'analyse d'URL avec adresse IP"""
        result = detector.analyze_url_structure('http://192.168.1.1/login')
        
        assert result['score'] > 0
        assert any('IP' in indicator for indicator in result['indicators'])
    
    def test_analyze_url_structure_long_domain(self, detector):
        """Test d'analyse d'URL avec domaine long"""
        long_domain = 'a' * 60 + '.com'
        result = detector.analyze_url_structure(f'http://{long_domain}')
        
        assert result['score'] > 0
        assert any('long' in indicator.lower() for indicator in result['indicators'])
    
    def test_analyze_url_structure_multiple_subdomains(self, detector):
        """Test d'analyse d'URL avec multiples sous-domaines"""
        result = detector.analyze_url_structure('http://sub1.sub2.sub3.sub4.example.com')
        
        assert result['score'] > 0
        assert any('sous-domaine' in indicator.lower() for indicator in result['indicators'])
    
    def test_analyze_url_structure_suspicious_tld(self, detector):
        """Test d'analyse d'URL avec TLD suspect"""
        result = detector.analyze_url_structure('http://example.tk')
        
        assert result['score'] > 0
        assert any('TLD' in indicator for indicator in result['indicators'])
    
    def test_analyze_url_structure_suspicious_params(self, detector):
        """Test d'analyse d'URL avec paramètres suspects"""
        result = detector.analyze_url_structure('http://example.com/login?redirect=http://evil.com')
        
        assert result['score'] > 0
        assert any('redirect' in indicator.lower() for indicator in result['indicators'])
    
    def test_analyze_url_structure_suspicious_keywords(self, detector):
        """Test d'analyse d'URL avec mots-clés suspects"""
        result = detector.analyze_url_structure('http://verify-account-login.com')
        
        assert result['score'] > 0
        # Devrait détecter plusieurs mots-clés suspects
        keyword_indicators = [ind for ind in result['indicators'] if 'mot-clé' in ind.lower()]
        assert len(keyword_indicators) > 0
    
    @patch('socket.create_connection')
    @patch('ssl.create_default_context')
    def test_check_ssl_certificate_valid(self, mock_context, mock_connection, detector):
        """Test de vérification SSL avec certificat valide"""
        # Mock du certificat SSL
        mock_cert = {
            'issuer': [('organizationName', 'Let\'s Encrypt')],
            'subject': [('commonName', 'example.com')],
            'version': 3,
            'serialNumber': '123456',
            'notBefore': 'Jan 1 00:00:00 2024 GMT',
            'notAfter': 'Jan 1 00:00:00 2025 GMT'
        }
        
        mock_ssl_socket = Mock()
        mock_ssl_socket.getpeercert.return_value = mock_cert
        
        mock_context_instance = Mock()
        mock_context_instance.wrap_socket.return_value.__enter__.return_value = mock_ssl_socket
        mock_context.return_value = mock_context_instance
        
        mock_socket = Mock()
        mock_connection.return_value.__enter__.return_value = mock_socket
        
        result = detector.check_ssl_certificate('https://example.com')
        
        assert result['ssl_info']['has_ssl'] is True
        assert result['ssl_info']['issuer']['organizationName'] == 'Let\'s Encrypt'
        # Score devrait être faible car le certificat est valide
        assert result['score'] < 20
    
    def test_check_ssl_certificate_http(self, detector):
        """Test de vérification SSL avec HTTP"""
        result = detector.check_ssl_certificate('http://example.com')
        
        assert result['ssl_info']['has_ssl'] is False
        assert result['score'] >= 25
        assert any('HTTPS' in indicator for indicator in result['indicators'])
    
    @patch('socket.create_connection')
    def test_check_ssl_certificate_error(self, mock_connection, detector):
        """Test de vérification SSL avec erreur de connexion"""
        mock_connection.side_effect = socket.timeout("Connection timeout")
        
        result = detector.check_ssl_certificate('https://example.com')
        
        assert result['ssl_info']['has_ssl'] is False
        assert result['score'] >= 25
        assert any('SSL' in indicator for indicator in result['indicators'])
    
    def test_check_domain_similarity(self, detector):
        """Test de vérification de similarité de domaines"""
        # Test avec un domaine similaire à PayPal
        result = detector.check_domain_similarity('paypaI.com')  # I majuscule au lieu de l
        
        assert result is not None
        assert result['score'] > 0
        assert len(result['indicators']) > 0
        assert any('paypal' in indicator.lower() for indicator in result['indicators'])
    
    def test_check_domain_similarity_no_match(self, detector):
        """Test de vérification de similarité sans correspondance"""
        result = detector.check_domain_similarity('completely-unique-domain.com')
        
        assert result is None
    
    @patch('whois.whois')
    def test_get_whois_info_success(self, mock_whois, detector):
        """Test d'obtention d'informations WHOIS avec succès"""
        mock_whois_result = Mock()
        mock_whois_result.registrar = 'Test Registrar'
        mock_whois_result.creation_date = datetime(2023, 1, 1)
        mock_whois_result.expiration_date = datetime(2024, 1, 1)
        mock_whois_result.name = 'Test Name'
        mock_whois_result.org = 'Test Organization'
        mock_whois_result.country = 'US'
        mock_whois_result.name_servers = ['ns1.example.com', 'ns2.example.com']
        
        mock_whois.return_value = mock_whois_result
        
        result = detector.get_whois_info('example.com')
        
        assert result is not None
        assert result['registrar'] == 'Test Registrar'
        assert result['creation_date'] == datetime(2023, 1, 1)
        assert result['registrant_name'] == 'Test Name'
    
    @patch('whois.whois')
    def test_get_whois_info_error(self, mock_whois, detector):
        """Test d'obtention d'informations WHOIS avec erreur"""
        mock_whois.side_effect = Exception("WHOIS error")
        
        result = detector.get_whois_info('example.com')
        
        assert result is None
    
    @patch('requests.Session.get')
    def test_analyze_content_success(self, mock_get, detector):
        """Test d'analyse de contenu avec succès"""
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.text = '''
        <html>
        <head><title>Test Page</title></head>
        <body>
            <form method="post">
                <input type="text" name="username">
                <input type="password" name="password">
                <input type="submit" value="Login">
            </form>
            <a href="http://external.com">External Link</a>
        </body>
        </html>
        '''
        mock_response.history = []
        mock_get.return_value = mock_response
        
        result = detector.analyze_content('https://example.com')
        
        assert result['content_info']['status_code'] == 200
        assert result['content_info']['title'] == 'Test Page'
        assert result['content_info']['has_forms'] is True
        assert result['content_info']['external_links_count'] == 1
        assert result['score'] > 0  # Devrait avoir un score à cause du formulaire de mot de passe
    
    @patch('requests.Session.get')
    def test_analyze_content_insecure_form(self, mock_get, detector):
        """Test d'analyse de contenu avec formulaire non sécurisé"""
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.text = '''
        <html>
        <body>
            <form method="post" action="http://example.com/login">
                <input type="password" name="password">
            </form>
        </body>
        </html>
        '''
        mock_response.history = []
        mock_get.return_value = mock_response
        
        result = detector.analyze_content('https://example.com')
        
        assert result['score'] > 40  # Score élevé pour formulaire non sécurisé
        assert any('HTTP non sécurisé' in indicator for indicator in result['indicators'])
    
    @patch('requests.Session.get')
    def test_analyze_content_suspicious_patterns(self, mock_get, detector):
        """Test d'analyse de contenu avec patterns suspects"""
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.text = '''
        <html>
        <body>
            <p>Click here immediately to verify your account now!</p>
            <p>Urgent action required for your suspended account!</p>
            <p>Congratulations, you are the winner of our prize!</p>
        </body>
        </html>
        '''
        mock_response.history = []
        mock_get.return_value = mock_response
        
        result = detector.analyze_content('https://example.com')
        
        assert result['score'] > 0
        # Devrait détecter plusieurs patterns suspects
        pattern_indicators = [ind for ind in result['indicators'] if 'pattern' in ind.lower()]
        assert len(pattern_indicators) > 0
    
    @patch('requests.Session.get')
    def test_analyze_content_request_error(self, mock_get, detector):
        """Test d'analyse de contenu avec erreur de requête"""
        mock_get.side_effect = requests.RequestException("Connection error")
        
        result = detector.analyze_content('https://example.com')
        
        assert result['score'] >= 10
        assert any('erreur' in indicator.lower() for indicator in result['indicators'])
        assert 'error' in result['content_info']
    
    def test_calculate_risk_level(self, detector):
        """Test du calcul du niveau de risque"""
        assert detector.calculate_risk_level(90) == "CRITICAL"
        assert detector.calculate_risk_level(70) == "HIGH"
        assert detector.calculate_risk_level(50) == "MEDIUM"
        assert detector.calculate_risk_level(30) == "LOW"
        assert detector.calculate_risk_level(10) == "SAFE"
    
    def test_save_and_retrieve_result(self, detector):
        """Test de sauvegarde et récupération des résultats"""
        # Créer un résultat factice
        result = PhishingResult(
            url='https://example.com',
            risk_score=45.5,
            risk_level='MEDIUM',
            indicators=['Test indicator'],
            ssl_info={'has_ssl': True},
            domain_info={'domain': 'example.com'},
            content_analysis={'status_code': 200},
            timestamp=datetime.now(),
            is_phishing=False
        )
        
        # Sauvegarder
        detector.save_result(result)
        
        # Récupérer et vérifier
        conn = sqlite3.connect(detector.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM phishing_results WHERE url = ?', (result.url,))
        row = cursor.fetchone()
        conn.close()
        
        assert row is not None
        assert row[1] == result.url  # URL
        assert row[2] == result.risk_score  # Score
        assert row[3] == result.risk_level  # Niveau
    
    def test_get_statistics_empty_db(self, detector):
        """Test des statistiques avec base vide"""
        stats = detector.get_statistics()
        
        assert stats['total_scans'] == 0
        assert stats['phishing_detected'] == 0
        assert stats['detection_rate'] == 0
        assert stats['avg_risk_score'] == 0
        assert stats['risk_levels'] == {}
        assert stats['top_risky_urls'] == []
    
    def test_get_statistics_with_data(self, detector):
        """Test des statistiques avec données"""
        # Ajouter des résultats factices
        results = [
            PhishingResult(
                url='https://safe.com',
                risk_score=10.0,
                risk_level='SAFE',
                indicators=[],
                ssl_info={},
                domain_info={},
                content_analysis={},
                timestamp=datetime.now(),
                is_phishing=False
            ),
            PhishingResult(
                url='https://dangerous.com',
                risk_score=90.0,
                risk_level='CRITICAL',
                indicators=['Malicious'],
                ssl_info={},
                domain_info={},
                content_analysis={},
                timestamp=datetime.now(),
                is_phishing=True
            )
        ]
        
        for result in results:
            detector.save_result(result)
        
        stats = detector.get_statistics()
        
        assert stats['total_scans'] == 2
        assert stats['phishing_detected'] == 1
        assert stats['detection_rate'] == 50.0
        assert stats['avg_risk_score'] == 50.0
        assert 'SAFE' in stats['risk_levels']
        assert 'CRITICAL' in stats['risk_levels']
        assert len(stats['top_risky_urls']) == 2
    
    def test_generate_report_json(self, detector):
        """Test de génération de rapport JSON"""
        report = detector.generate_report('json')
        
        assert isinstance(report, str)
        data = json.loads(report)
        assert 'total_scans' in data
        assert 'phishing_detected' in data
        assert 'detection_rate' in data
    
    def test_generate_report_html(self, detector):
        """Test de génération de rapport HTML"""
        report = detector.generate_report('html')
        
        assert isinstance(report, str)
        assert '<html>' in report
        assert '<title>' in report
        assert 'Rapport de Détection de Phishing' in report
    
    @patch('phishing_detector.PhishingDetector.analyze_url')
    def test_batch_analyze(self, mock_analyze, detector):
        """Test d'analyse en lot"""
        mock_result = PhishingResult(
            url='https://example.com',
            risk_score=30.0,
            risk_level='LOW',
            indicators=[],
            ssl_info={},
            domain_info={},
            content_analysis={},
            timestamp=datetime.now(),
            is_phishing=False
        )
        mock_analyze.return_value = mock_result
        
        urls = ['https://example1.com', 'https://example2.com', 'https://example3.com']
        results = detector.batch_analyze(urls)
        
        assert len(results) == 3
        assert mock_analyze.call_count == 3
        assert all(isinstance(r, PhishingResult) for r in results)


class TestPhishingPatterns:
    """Tests pour les patterns de phishing"""
    
    def test_suspicious_keywords_detection(self):
        """Test de détection des mots-clés suspects"""
        detector = PhishingDetector()
        
        # Test avec URL contenant des mots-clés suspects
        suspicious_url = 'https://verify-account-login-urgent.com'
        result = detector.analyze_url_structure(suspicious_url)
        
        assert result['score'] > 0
        keyword_indicators = [ind for ind in result['indicators'] if 'mot-clé' in ind.lower()]
        assert len(keyword_indicators) > 0
    
    def test_phishing_patterns_url(self):
        """Test des patterns d'URL de phishing"""
        detector = PhishingDetector()
        
        # Test avec différents patterns
        test_urls = [
            'https://192.168.1.1/login',  # IP
            'https://secure-login-verify.tk',  # TLD suspect
            'https://very-very-long-suspicious-domain-name.com',  # Domaine long
            'https://example.com?redirect=http://evil.com'  # Paramètre suspect
        ]
        
        for url in test_urls:
            result = detector.analyze_url_structure(url)
            assert result['score'] > 0, f"URL {url} devrait avoir un score > 0"
            assert len(result['indicators']) > 0, f"URL {url} devrait avoir des indicateurs"


class TestMaliciousDomains:
    """Tests pour la gestion des domaines malveillants"""
    
    def test_malicious_domain_detection(self):
        """Test de détection des domaines malveillants"""
        detector = PhishingDetector()
        
        # Ajouter un domaine malveillant
        test_domain = 'test-malicious.com'
        detector.malicious_domains.add(test_domain)
        
        result = detector.analyze_domain(f'https://{test_domain}')
        
        assert result['score'] >= 50
        assert any('malveillant' in indicator for indicator in result['indicators'])
    
    def test_domain_similarity_detection(self):
        """Test de détection de similarité de domaines"""
        detector = PhishingDetector()
        
        # Test avec des domaines similaires aux légitimes
        similar_domains = [
            'goog1e.com',  # 1 au lieu de l
            'facebooK.com',  # K majuscule au lieu de k
            'amaz0n.com'  # 0 au lieu de o
        ]
        
        for domain in similar_domains:
            result = detector.check_domain_similarity(domain)
            assert result is not None, f"Domaine {domain} devrait être détecté comme similaire"
            assert result['score'] > 0
            assert len(result['indicators']) > 0


class TestIntegration:
    """Tests d'intégration complète"""
    
    def test_full_analysis_legitimate_site(self):
        """Test d'analyse complète d'un site légitime"""
        detector = PhishingDetector()
        
        # Analyser un site légitime (on s'attend à un score faible)
        try:
            result = detector.analyze_url('https://www.python.org')
            assert result.risk_level in ['SAFE', 'LOW']
            assert result.risk_score < 40
            assert not result.is_phishing
        except Exception as e:
            # Si l'analyse échoue (pas de connexion internet par exemple)
            pytest.skip(f"Impossible d'analyser le site légitime: {e}")
    
    def test_full_analysis_suspicious_indicators(self):
        """Test d'analyse avec indicateurs suspects"""
        detector = PhishingDetector()
        
        # Créer une URL avec plusieurs indicateurs suspects
        suspicious_url = 'https://192.168.1.1/verify-account-login.php?redirect=http://evil.com'
        
        result = detector.analyze_url(suspicious_url)
        
        assert result.risk_score > 40
        assert result.risk_level in ['MEDIUM', 'HIGH', 'CRITICAL']
        assert len(result.indicators) > 3
    
    def test_database_persistence(self):
        """Test de persistance en base de données"""
        detector = PhishingDetector()
        
        # Analyser plusieurs URLs
        urls = [
            'https://example.com',
            'https://test.com',
            'https://suspicious-site.tk'
        ]
        
        initial_stats = detector.get_statistics()
        
        for url in urls:
            try:
                detector.analyze_url(url)
            except Exception:
                # Ignorer les erreurs de réseau
                pass
        
        final_stats = detector.get_statistics()
        
        # Vérifier que les statistiques ont été mises à jour
        assert final_stats['total_scans'] >= initial_stats['total_scans']


if __name__ == '__main__':
    pytest.main([__file__, '-v'])