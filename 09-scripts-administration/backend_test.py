#!/usr/bin/env python3
"""
Backend Test Suite for System Administration Scripts
Comprehensive functional testing of all CLI commands and system operations
"""

import os
import sys
import json
import time
import subprocess
import tempfile
import shutil
from pathlib import Path
import sqlite3
import datetime

class SystemAdminTester:
    """Comprehensive tester for system administration scripts"""
    
    def __init__(self):
        self.script_path = "/app/09-scripts-administration/sysadmin.py"
        self.test_dir = tempfile.mkdtemp(prefix="sysadmin_test_")
        self.original_dir = os.getcwd()
        self.tests_run = 0
        self.tests_passed = 0
        
        # Change to test directory
        os.chdir("/app/09-scripts-administration")
        
        print(f"🧪 System Administration Test Suite")
        print(f"📁 Test directory: {self.test_dir}")
        print(f"🔧 Script path: {self.script_path}")
        print("=" * 60)
    
    def run_command(self, cmd_args, expected_return_code=0, timeout=30):
        """Run a sysadmin command and return result"""
        cmd = [sys.executable, self.script_path] + cmd_args
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd="/app/09-scripts-administration"
            )
            
            return {
                'returncode': result.returncode,
                'stdout': result.stdout,
                'stderr': result.stderr,
                'success': result.returncode == expected_return_code
            }
        except subprocess.TimeoutExpired:
            return {
                'returncode': -1,
                'stdout': '',
                'stderr': 'Command timed out',
                'success': False
            }
        except Exception as e:
            return {
                'returncode': -1,
                'stdout': '',
                'stderr': str(e),
                'success': False
            }
    
    def extract_json_from_output(self, output):
        """Extract JSON from command output that may contain logging"""
        lines = output.strip().split('\n')
        
        # Try to find JSON starting from the end
        for i in range(len(lines) - 1, -1, -1):
            line = lines[i].strip()
            if line.startswith('{'):
                # Found potential JSON start, collect until end
                json_lines = []
                for j in range(i, len(lines)):
                    json_lines.append(lines[j])
                
                json_text = '\n'.join(json_lines)
                try:
                    return json.loads(json_text)
                except json.JSONDecodeError:
                    continue
        
        # If no JSON found at end, try to find complete JSON block
        json_text = ""
        in_json = False
        brace_count = 0
        
        for line in lines:
            line = line.strip()
            if line.startswith('{') and not in_json:
                in_json = True
                json_text = line
                brace_count = line.count('{') - line.count('}')
            elif in_json:
                json_text += '\n' + line
                brace_count += line.count('{') - line.count('}')
                if brace_count == 0:
                    try:
                        return json.loads(json_text)
                    except json.JSONDecodeError:
                        pass
                    in_json = False
                    json_text = ""
        
        # Last resort: try the entire output
        try:
            return json.loads(output)
        except json.JSONDecodeError:
            return None
    
    def test_info_command(self):
        """Test the info command"""
        print("\n🔍 Testing INFO command...")
        self.tests_run += 1
        
        # Test basic info
        result = self.run_command(['info'])
        if result['success'] and 'Système:' in result['stdout']:
            print("✅ Basic info command works")
            self.tests_passed += 1
        else:
            print(f"❌ Basic info failed: {result['stderr']}")
            return False
        
        # Test detailed info
        result = self.run_command(['info', '--detailed'])
        if result['success']:
            data = self.extract_json_from_output(result['stdout'])
            if data and 'hostname' in data and 'cpu_percent' in data:
                print("✅ Detailed info command works")
                self.tests_passed += 1
            else:
                print("❌ Detailed info missing required fields")
        else:
            print(f"❌ Detailed info failed: {result['stderr']}")
        
        return True
    
    def test_monitor_command(self):
        """Test the monitor command"""
        print("\n📊 Testing MONITOR command...")
        self.tests_run += 1
        
        # Test single monitoring run
        result = self.run_command(['monitor', '--once'])
        if result['success']:
            data = self.extract_json_from_output(result['stdout'])
            if data and 'timestamp' in data and 'cpu_percent' in data:
                print("✅ Monitor --once command works")
                self.tests_passed += 1
                
                # Check if data was stored in database
                if os.path.exists('sysadmin.db'):
                    conn = sqlite3.connect('sysadmin.db')
                    cursor = conn.cursor()
                    cursor.execute('SELECT COUNT(*) FROM system_metrics')
                    count = cursor.fetchone()[0]
                    conn.close()
                    
                    if count > 0:
                        print("✅ Monitoring data stored in database")
                    else:
                        print("⚠️  No monitoring data found in database")
                
            else:
                print("❌ Monitor output missing required fields")
        else:
            print(f"❌ Monitor --once failed: {result['stderr']}")
        
        return True
    
    def test_backup_command(self):
        """Test the backup command"""
        print("\n💾 Testing BACKUP command...")
        self.tests_run += 1
        
        # Create test source directory
        test_source = os.path.join(self.test_dir, "test_source")
        test_backup_dest = os.path.join(self.test_dir, "test_backup")
        os.makedirs(test_source, exist_ok=True)
        os.makedirs(test_backup_dest, exist_ok=True)
        
        # Create some test files
        for i in range(5):
            with open(os.path.join(test_source, f"test_file_{i}.txt"), 'w') as f:
                f.write(f"Test content {i}\n" * 100)
        
        # Test backup creation
        result = self.run_command([
            'backup', '--create',
            '--sources', test_source,
            '--destination', test_backup_dest
        ], timeout=60)
        
        if result['success']:
            data = self.extract_json_from_output(result['stdout'])
            if data and 'backup_id' in data and data.get('success', False):
                print("✅ Backup creation works")
                self.tests_passed += 1
                
                # Check if backup file exists
                backup_files = [f for f in os.listdir(test_backup_dest) if f.endswith('.tar.gz')]
                if backup_files:
                    print(f"✅ Backup file created: {backup_files[0]}")
                    
                    # Test backup verification
                    backup_path = os.path.join(test_backup_dest, backup_files[0])
                    verify_result = self.run_command(['backup', '--verify', backup_path])
                    if verify_result['success'] and 'valide' in verify_result['stdout']:
                        print("✅ Backup verification works")
                    else:
                        print("❌ Backup verification failed")
                else:
                    print("❌ No backup file found")
            else:
                print("❌ Backup creation failed or incomplete")
        else:
            print(f"❌ Backup creation failed: {result['stderr']}")
        
        return True
    
    def test_cleanup_command(self):
        """Test the cleanup command"""
        print("\n🧹 Testing CLEANUP command...")
        self.tests_run += 1
        
        # Create test temp directory
        test_temp = os.path.join(self.test_dir, "test_temp")
        os.makedirs(test_temp, exist_ok=True)
        
        # Create some temp files
        for i in range(10):
            temp_file = os.path.join(test_temp, f"temp_{i}.tmp")
            with open(temp_file, 'w') as f:
                f.write("temporary content\n" * 50)
            
            # Make some files old
            if i < 5:
                old_time = time.time() - (8 * 24 * 3600)  # 8 days old
                os.utime(temp_file, (old_time, old_time))
        
        # Test temp cleanup (this will clean system temp dirs, not our test dir)
        result = self.run_command(['cleanup', '--temp'])
        if result['success']:
            data = self.extract_json_from_output(result['stdout'])
            if data and 'files_deleted' in data and 'space_freed' in data:
                print("✅ Temp cleanup command works")
                self.tests_passed += 1
            else:
                print("❌ Temp cleanup output missing required fields")
        else:
            print(f"❌ Temp cleanup failed: {result['stderr']}")
        
        # Test log cleanup
        result = self.run_command(['cleanup', '--logs'])
        if result['success']:
            data = self.extract_json_from_output(result['stdout'])
            if data and 'files_deleted' in data:
                print("✅ Log cleanup command works")
            else:
                print("❌ Log cleanup output missing required fields")
        else:
            print(f"❌ Log cleanup failed: {result['stderr']}")
        
        # Test full cleanup
        result = self.run_command(['cleanup', '--full'], timeout=60)
        if result['success']:
            data = self.extract_json_from_output(result['stdout'])
            if data and 'summary' in data:
                print("✅ Full cleanup command works")
            else:
                print("❌ Full cleanup output missing summary")
        else:
            print(f"❌ Full cleanup failed: {result['stderr']}")
        
        return True
    
    def test_report_command(self):
        """Test the report command"""
        print("\n📋 Testing REPORT command...")
        self.tests_run += 1
        
        # First ensure we have some monitoring data
        self.run_command(['monitor', '--once'])
        time.sleep(1)
        
        # Test report generation
        result = self.run_command(['report', '--generate'])
        if result['success']:
            data = self.extract_json_from_output(result['stdout'])
            if data and 'generation_time' in data and 'hostname' in data:
                print("✅ Report generation works")
                self.tests_passed += 1
                
                # Check report content
                if 'cpu_stats' in data and 'memory_stats' in data:
                    print("✅ Report contains system statistics")
                else:
                    print("⚠️  Report missing some statistics")
            else:
                print("❌ Report output missing required fields")
        else:
            print(f"❌ Report generation failed: {result['stderr']}")
        
        return True
    
    def test_schedule_command(self):
        """Test the schedule command"""
        print("\n⏰ Testing SCHEDULE command...")
        self.tests_run += 1
        
        # Test cron setup
        result = self.run_command(['schedule', '--setup'])
        if result['success']:
            if 'sysadmin.cron' in result['stdout']:
                print("✅ Schedule setup works")
                self.tests_passed += 1
                
                # Check if cron file was created
                if os.path.exists('sysadmin.cron'):
                    print("✅ Cron file created successfully")
                    with open('sysadmin.cron', 'r') as f:
                        content = f.read()
                        if 'monitor --once' in content and 'backup --create' in content:
                            print("✅ Cron file contains expected jobs")
                        else:
                            print("⚠️  Cron file missing some expected jobs")
                else:
                    print("❌ Cron file not created")
            else:
                print("❌ Schedule setup output unexpected")
        else:
            print(f"❌ Schedule setup failed: {result['stderr']}")
        
        return True
    
    def test_database_operations(self):
        """Test database operations"""
        print("\n🗄️  Testing DATABASE operations...")
        self.tests_run += 1
        
        # Check if database exists and has expected tables
        if os.path.exists('sysadmin.db'):
            try:
                conn = sqlite3.connect('sysadmin.db')
                cursor = conn.cursor()
                
                # Check tables exist
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
                tables = [row[0] for row in cursor.fetchall()]
                
                expected_tables = ['system_metrics', 'backups', 'system_events']
                if all(table in tables for table in expected_tables):
                    print("✅ Database has all expected tables")
                    self.tests_passed += 1
                    
                    # Check if we have some data
                    cursor.execute("SELECT COUNT(*) FROM system_metrics")
                    metrics_count = cursor.fetchone()[0]
                    
                    cursor.execute("SELECT COUNT(*) FROM system_events")
                    events_count = cursor.fetchone()[0]
                    
                    print(f"📊 Database contains {metrics_count} metrics, {events_count} events")
                else:
                    print(f"❌ Database missing tables. Found: {tables}")
                
                conn.close()
            except Exception as e:
                print(f"❌ Database error: {e}")
        else:
            print("❌ Database file not found")
        
        return True
    
    def test_error_handling(self):
        """Test error handling and edge cases"""
        print("\n🚨 Testing ERROR handling...")
        self.tests_run += 1
        
        # Test invalid command
        result = self.run_command(['invalid_command'], expected_return_code=2)
        if not result['success'] and result['returncode'] == 2:
            print("✅ Invalid command properly rejected")
            self.tests_passed += 1
        else:
            print("❌ Invalid command not properly handled")
        
        # Test backup with non-existent source
        result = self.run_command([
            'backup', '--create',
            '--sources', '/non/existent/path',
            '--destination', self.test_dir
        ], expected_return_code=1)
        
        if not result['success']:
            print("✅ Non-existent backup source properly handled")
        else:
            print("⚠️  Non-existent backup source should fail")
        
        # Test backup verification with non-existent file
        result = self.run_command([
            'backup', '--verify', '/non/existent/backup.tar.gz'
        ], expected_return_code=1)
        
        if not result['success']:
            print("✅ Non-existent backup file properly handled")
        else:
            print("⚠️  Non-existent backup file should fail")
        
        return True
    
    def test_performance(self):
        """Test performance aspects"""
        print("\n⚡ Testing PERFORMANCE...")
        self.tests_run += 1
        
        # Test monitoring performance
        start_time = time.time()
        result = self.run_command(['monitor', '--once'])
        monitor_time = time.time() - start_time
        
        if result['success'] and monitor_time < 10:
            print(f"✅ Monitoring completes in {monitor_time:.2f}s (< 10s)")
            self.tests_passed += 1
        else:
            print(f"⚠️  Monitoring took {monitor_time:.2f}s (might be slow)")
        
        # Test report generation performance
        start_time = time.time()
        result = self.run_command(['report', '--generate'])
        report_time = time.time() - start_time
        
        if result['success'] and report_time < 5:
            print(f"✅ Report generation completes in {report_time:.2f}s (< 5s)")
        else:
            print(f"⚠️  Report generation took {report_time:.2f}s (might be slow)")
        
        return True
    
    def test_integration_workflow(self):
        """Test complete integration workflow"""
        print("\n🔄 Testing INTEGRATION workflow...")
        self.tests_run += 1
        
        workflow_success = True
        
        # Step 1: Monitor system
        print("  Step 1: Monitoring system...")
        result = self.run_command(['monitor', '--once'])
        if not result['success']:
            print("  ❌ Monitoring failed")
            workflow_success = False
        
        # Step 2: Create backup
        print("  Step 2: Creating backup...")
        test_source = os.path.join(self.test_dir, "workflow_source")
        test_backup_dest = os.path.join(self.test_dir, "workflow_backup")
        os.makedirs(test_source, exist_ok=True)
        os.makedirs(test_backup_dest, exist_ok=True)
        
        # Create test file
        with open(os.path.join(test_source, "workflow_test.txt"), 'w') as f:
            f.write("Integration test file\n")
        
        result = self.run_command([
            'backup', '--create',
            '--sources', test_source,
            '--destination', test_backup_dest
        ], timeout=30)
        
        if not result['success']:
            print("  ❌ Backup creation failed")
            workflow_success = False
        
        # Step 3: Cleanup
        print("  Step 3: System cleanup...")
        result = self.run_command(['cleanup', '--temp'])
        if not result['success']:
            print("  ❌ Cleanup failed")
            workflow_success = False
        
        # Step 4: Generate report
        print("  Step 4: Generating report...")
        result = self.run_command(['report', '--generate'])
        if not result['success']:
            print("  ❌ Report generation failed")
            workflow_success = False
        
        if workflow_success:
            print("✅ Complete integration workflow successful")
            self.tests_passed += 1
        else:
            print("❌ Integration workflow had failures")
        
        return workflow_success
    
    def cleanup(self):
        """Cleanup test environment"""
        os.chdir(self.original_dir)
        shutil.rmtree(self.test_dir, ignore_errors=True)
        
        # Clean up test files in script directory
        test_files = [
            '/app/09-scripts-administration/sysadmin.cron'
        ]
        for file_path in test_files:
            if os.path.exists(file_path):
                try:
                    os.remove(file_path)
                except:
                    pass
    
    def run_all_tests(self):
        """Run all tests"""
        print("🚀 Starting comprehensive system administration tests...\n")
        
        try:
            # Core functionality tests
            self.test_info_command()
            self.test_monitor_command()
            self.test_backup_command()
            self.test_cleanup_command()
            self.test_report_command()
            self.test_schedule_command()
            
            # System tests
            self.test_database_operations()
            self.test_error_handling()
            self.test_performance()
            
            # Integration test
            self.test_integration_workflow()
            
        except KeyboardInterrupt:
            print("\n⚠️  Tests interrupted by user")
        except Exception as e:
            print(f"\n❌ Unexpected error during testing: {e}")
        finally:
            self.cleanup()
        
        # Print summary
        print("\n" + "=" * 60)
        print(f"📊 TEST SUMMARY")
        print(f"Tests run: {self.tests_run}")
        print(f"Tests passed: {self.tests_passed}")
        print(f"Success rate: {(self.tests_passed/self.tests_run*100):.1f}%" if self.tests_run > 0 else "0%")
        
        if self.tests_passed == self.tests_run:
            print("🎉 ALL TESTS PASSED!")
            return 0
        else:
            print(f"⚠️  {self.tests_run - self.tests_passed} tests failed")
            return 1

def main():
    """Main test function"""
    tester = SystemAdminTester()
    return tester.run_all_tests()

if __name__ == "__main__":
    sys.exit(main())