#!/usr/bin/env python3
"""
Network Penetration Testing Tool
Created for CSCN-461 king of the hill Lab
Author: Josiah Leaman
Liberty University - Fall 2025


"""

import argparse
import socket
import sys
import time
from datetime import datetime

# Need paramiko for SSH stuff - had to pip install this
try:
    import paramiko
except ImportError:
    print("Error: paramiko not installed. Run: pip install paramiko")
    sys.exit(1)

class NetworkPenTester:

    def __init__(self, target, output_file="pentest_results.txt"):
        self.target = target
        self.output_file = output_file
        self.results = []  
        self.start_time = datetime.now()
        
    def log_result(self, message, severity="INFO"):
    
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_entry = f"[{timestamp}] [{severity}] {message}"
        print(log_entry)
        self.results.append(log_entry)
        
    def port_scan(self, port_range=(20, 1024)):
        self.log_result(f"Starting port scan on {self.target}", "INFO")
        open_ports = []
        
        # Loop through each port and try to connect
        for port in range(port_range[0], port_range[1]):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)  # Don't wait too long for each port
                result = sock.connect_ex((self.target, port))
                
                # connect_ex returns 0 if connection successful
                if result == 0:
                    open_ports.append(port)
                    self.log_result(f"Port {port} is OPEN", "FINDING")
                sock.close()
            except socket.error:
                
                pass
                
        self.log_result(f"Port scan complete. Found {len(open_ports)} open ports", "INFO")
        return open_ports
    
    def ssh_authentication_test(self, username_list, password_list):
        """
        Tests common username/password combinations
        This is basically what Hydra does but I wanted to code it myself
        Important: Only use on authorized systems!
        """
        self.log_result(f"Testing SSH authentication on {self.target}:22", "INFO")
        
        # Try every username with every password
        for username in username_list:
            for password in password_list:
                try:
                    # Set up SSH client
                    client = paramiko.SSHClient()
                    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                    
                    # Trys to connect with these credentials
                    client.connect(
                        self.target, 
                        username=username, 
                        password=password,
                        timeout=3,
                        look_for_keys=False,  # Don't use SSH keys
                        allow_agent=False
                    )
                    
                    # login worked
                    self.log_result(f"SUCCESS: Valid credentials found - {username}:{password}", "CRITICAL")
                    client.close()
                    return (username, password)
                    
                except paramiko.AuthenticationException:
                    # Wrong password 
                    pass
                except Exception as e:
                    # Some type of other error 
                    self.log_result(f"Connection error: {str(e)}", "ERROR")
                    break
                    
        self.log_result("No valid SSH credentials found in provided lists", "INFO")
        return None
    
    def service_detection(self, port):
        """
        Try to figure out what service is running on an open port
        Sends a basic HTTP request and looks at the response (banner grabbing)
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect((self.target, port))
            
            # Sends a simple HTTP request to see what responds
            sock.send(b"GET / HTTP/1.0\r\n\r\n")
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()
            
            if banner:
                # Only show first 100 chars so logs don't get huge
                self.log_result(f"Port {port} banner: {banner[:100]}", "FINDING")
                return banner
        except:
            # Service detection failed 
            pass
        return None
    
    def web_vulnerability_check(self):
        self.log_result(f"Checking web services on {self.target}", "INFO")
        
        # List of common admin/config pages that shouldn't be public
        common_paths = ['/admin', '/login', '/phpmyadmin', '/wp-admin', '/.git', '/config']
        
        try:
            import requests
            for path in common_paths:
                try:
                    response = requests.get(f"http://{self.target}{path}", timeout=3)
                    if response.status_code == 200:
                        self.log_result(f"Found accessible path: {path}", "FINDING")
                except:
                    # Path doesn't exist or the connection failed
                    pass
        except ImportError:
            
            self.log_result("requests library not available for web checks", "WARNING")
    
    def generate_report(self):
        """
        Save all findings to a text file
        Makes it easier to review results later
        """
        duration = (datetime.now() - self.start_time).total_seconds()
        
        with open(self.output_file, 'w') as f:
            f.write("="*70 + "\n")
            f.write("PENETRATION TEST REPORT\n")
            f.write("="*70 + "\n")
            f.write(f"Target: {self.target}\n")
            f.write(f"Test Date: {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Duration: {duration:.2f} seconds\n")
            f.write("="*70 + "\n\n")
            
            # Write all the log entries that where collected
            for result in self.results:
                f.write(result + "\n")
                
        self.log_result(f"Report saved to {self.output_file}", "INFO")

def main():
    """Main function - handles command line arguments and runs the tests"""
    parser = argparse.ArgumentParser(
        description="Network Penetration Testing Tool - For Authorized Testing Only"
    )
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument("--port-scan", action="store_true", help="Perform port scan")
    parser.add_argument("--ssh-test", action="store_true", help="Test SSH authentication")
    parser.add_argument("--web-check", action="store_true", help="Check for web vulnerabilities")
    parser.add_argument("--full", action="store_true", help="Run all tests")
    parser.add_argument("-o", "--output", default="pentest_results.txt", help="Output file")
    
    args = parser.parse_args()
    
    
    # Make sure user confirms they have authorization
    response = input("Do you have authorization to test this system? (yes/no): ")
    if response.lower() != "yes":
        print("Authorization not confirmed. Exiting.")
        sys.exit(1)
    
    # Create the pentester object
    pentester = NetworkPenTester(args.target, args.output)
    
    
    if args.full or args.port_scan:
        open_ports = pentester.port_scan()
        # Check what services are running on the first few open ports
        for port in open_ports[:5]:
            pentester.service_detection(port)
    
    if args.full or args.ssh_test:
        
        common_users = ['root', 'admin', 'user', 'kali', 'ubuntu']
        common_passwords = ['password', 'admin', '123456', 'root', 'toor']
        pentester.ssh_authentication_test(common_users, common_passwords)
    
    if args.full or args.web_check:
        pentester.web_vulnerability_check()
    
    # Saves everything to a report file
    pentester.generate_report()
    
    print("\n" + "="*70)
    print("Penetration test complete. Check results file for details.")
    print("="*70 + "\n")

if __name__ == "__main__":
    main()