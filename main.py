#!/usr/bin/env python3

import argparse
import subprocess
import sys
import re
import json
import tempfile
import os
import signal
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import requests

# Constants
MAX_WORKERS = 30

# Global flag for graceful shutdown
shutdown_flag = False

# Default TLDs to check
DEFAULT_TLDS = [".com", ".org", ".net", ".de", ".uk", ".fr", ".it", ".nl", ".es", ".cn", ".jp", ".in", ".ru", ".br", ".au", ".us", ".ca", ".mx", ".info", ".co", ".io", ".biz"]


def signal_handler(signum, frame):
    """Handle Ctrl+C gracefully"""
    global shutdown_flag
    shutdown_flag = True
    eprint("\n\n[!] Interrupt received. Stopping gracefully...")
    eprint("[!] Please wait for running checks to complete...")


def eprint(*args, **kwargs):
    """Print to stderr"""
    print(*args, file=sys.stderr, **kwargs)


def print_banner():
    """Display the tool banner to stderr"""
    banner = r"""
  ______ __     ____          ______ _             __           
 /_  __// /    / __ \        / ____/(_)____   ____/ /___   _____
  / /  / /    / / / /______ / /_   / // __ \ / __  // _ \ / ___/
 / /  / /___ / /_/ //_____// __/  / // / / // /_/ //  __// /    
/_/  /_____//_____/       /_/    /_//_/ /_/ \__,_/ \___//_/     
                                                                
    """
    eprint(banner)


def check_dependencies():
    """Check if required tools are installed"""
    dependencies = ["whois"]
    missing = []

    for dep in dependencies:
        try:
            subprocess.run(["which", dep], capture_output=True, check=True)
        except subprocess.CalledProcessError:
            missing.append(dep)

    if missing:
        eprint(f"Error: Missing dependencies: {', '.join(missing)}")
        eprint(f"Please install them before running this tool.")
        sys.exit(1)


def fetch_iana_tlds(json_mode):
    """
    Fetch and process TLD list from IANA

    Args:
        json_mode: Whether in JSON output mode

    Returns:
        Tuple of (list of TLDs, temp file path or None)
    """
    if not json_mode:
        eprint(f"Fetching TLD data from IANA...")

    try:
        response = requests.get("https://data.iana.org/TLD/tlds-alpha-by-domain.txt", timeout=30)
        response.raise_for_status()

        # Process TLDs: skip first line (comment), convert to lowercase, add dot prefix, sort
        tlds = []
        lines = response.text.splitlines()

        for line in lines[1:]:  # Skip first line
            line = line.strip()
            if line:
                tlds.append(f".{line.lower()}")

        # Sort and remove duplicates
        tlds = sorted(set(tlds))

        # Create temporary file
        temp_file = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt")
        temp_file.write("\n".join(tlds))
        temp_file.close()

        if not json_mode:
            eprint(f"Fetched {len(tlds)} TLDs from IANA")

        return tlds, temp_file.name

    except requests.RequestException as e:
        eprint(f"Error: Failed to fetch TLD list: {e}")
        sys.exit(1)
    except IOError as e:
        eprint(f"Error: Failed to create temporary file: {e}")
        sys.exit(1)


def load_tlds_from_file(tld_file):
    """
    Load TLDs from a file

    Args:
        tld_file: Path to the TLD file

    Returns:
        List of TLDs
    """
    try:
        with open(tld_file, "r") as f:
            tlds = [line.strip() for line in f if line.strip()]
        return tlds
    except IOError as e:
        eprint(f"Error: Failed to read TLD file: {e}")
        sys.exit(1)


def check_domain_availability(domain, show_registered=True, show_available=True):
    """
    Check if a domain is available or registered

    Args:
        domain: Domain name to check
        show_registered: Whether to display registered domains
        show_available: Whether to display available domains

    Returns:
        Dictionary with domain status information
    """
    global shutdown_flag

    # Check if shutdown was requested
    if shutdown_flag:
        return None

    try:
        # Run whois command
        result = subprocess.run(["whois", domain], capture_output=True, text=True, timeout=30)

        whois_output = result.stdout.lower()

        # Check for signs of registration
        registration_indicators = ["name server", "nserver", "nameservers", "status: active", "status: ok"]

        is_registered = any(indicator in whois_output for indicator in registration_indicators)

        if is_registered:
            if show_registered:
                # Try to extract expiry date
                expiry_date = extract_expiry_date(result.stdout)
                return {"domain": domain, "status": "registered", "expiry_date": expiry_date}
            return None
        else:
            if show_available:
                return {"domain": domain, "status": "available", "expiry_date": None}
            return None

    except subprocess.TimeoutExpired:
        if shutdown_flag:
            return None
        return {"domain": domain, "status": "timeout", "expiry_date": None}
    except Exception as e:
        if shutdown_flag:
            return None
        return {"domain": domain, "status": "error", "expiry_date": None, "error": str(e)}


def extract_expiry_date(whois_output):
    """
    Extract expiry date from whois output

    Args:
        whois_output: Raw whois output

    Returns:
        Expiry date string or None
    """
    # Common expiry date patterns
    patterns = [
        r"Expiry Date:\s*(\d{4}-\d{2}-\d{2})",
        r"Expiration Date:\s*(\d{4}-\d{2}-\d{2})",
        r"Registry Expiry Date:\s*(\d{4}-\d{2}-\d{2})",
        r"Expiration Time:\s*(\d{4}-\d{2}-\d{2})",
        r"expires:\s*(\d{4}-\d{2}-\d{2})",
        r"paid-till:\s*(\d{4}-\d{2}-\d{2})",
    ]

    for pattern in patterns:
        match = re.search(pattern, whois_output, re.IGNORECASE)
        if match:
            return match.group(1)

    return None


def format_result(result):
    """
    Format domain check result for display

    Args:
        result: Result dictionary from check_domain_availability

    Returns:
        Formatted string
    """
    if result is None:
        return None

    domain = result["domain"]
    status = result["status"]

    if status == "available":
        return f"[\033[1;32mavail\033[0m] {domain}"
    elif status == "registered":
        expiry = result.get("expiry_date")
        if expiry:
            return f"[\033[1;31mtaken\033[0m] {domain} - Exp Date: {expiry}"
        else:
            return f"[\033[1;31mtaken\033[0m] {domain} - No expiry date found"
    elif status == "timeout":
        return f"[\033[0;33mtimeout\033[0m] {domain}"
    elif status == "error":
        error_msg = result.get("error", "Unknown error")
        return f"[\033[0;31merror\033[0m] {domain} - {error_msg}"


def format_plain_result(result):
    """
    Format domain check result for plain text file output

    Args:
        result: Result dictionary from check_domain_availability

    Returns:
        Plain text formatted string
    """
    if result is None:
        return None

    domain = result["domain"]
    status = result["status"]

    if status == "available":
        return f"[avail] {domain}"
    elif status == "registered":
        expiry = result.get("expiry_date")
        if expiry:
            return f"[taken] {domain} - Exp Date: {expiry}"
        else:
            return f"[taken] {domain} - No expiry date found"
    elif status == "timeout":
        return f"[timeout] {domain}"
    elif status == "error":
        error_msg = result.get("error", "Unknown error")
        return f"[error] {domain} - {error_msg}"


def output_json(results, output_file=None):
    """
    Output results in JSON format

    Args:
        results: List of result dictionaries
        output_file: Optional file path to write JSON output
    """
    from datetime import datetime

    # Prepare JSON structure
    json_output = {
        "timestamp": datetime.now().isoformat(),
        "total_checked": len(results),
        "statistics": {
            "available": sum(1 for r in results if r and r["status"] == "available"),
            "registered": sum(1 for r in results if r and r["status"] == "registered"),
            "timeout": sum(1 for r in results if r and r["status"] == "timeout"),
            "error": sum(1 for r in results if r and r["status"] == "error"),
        },
        "domains": [],
    }

    # Add domain details
    for result in results:
        if result:
            domain_info = {"domain": result["domain"], "status": result["status"]}

            if result.get("expiry_date"):
                domain_info["expiry_date"] = result["expiry_date"]

            if result.get("error"):
                domain_info["error"] = result["error"]

            json_output["domains"].append(domain_info)

    # Sort domains by status (available first, then registered, then others)
    status_order = {"available": 0, "registered": 1, "timeout": 2, "error": 3}
    json_output["domains"].sort(key=lambda x: status_order.get(x["status"], 4))

    json_str = json.dumps(json_output, indent=2, ensure_ascii=False)

    if output_file:
        try:
            with open(output_file, "w") as f:
                f.write(json_str)
            eprint(f"\nJSON output saved to: {output_file}")
        except IOError as e:
            eprint(f"\nError: Failed to write JSON file: {e}")
            eprint(f"\nJSON Output:")
            print(json_str)
    else:
        print(json_str)


def output_plain_text(results, output_file, show_registered=True, show_available=True):
    """
    Output results in plain text format to file

    Args:
        results: List of result dictionaries
        output_file: File path to write output
        show_registered: Whether to include registered domains
        show_available: Whether to include available domains
    """
    try:
        with open(output_file, "w") as f:
            f.write("=" * 50 + "\n")
            f.write("Domain Availability Check Results\n")
            f.write("=" * 50 + "\n\n")

            for result in results:
                if result:
                    formatted = format_plain_result(result)
                    if formatted:
                        f.write(formatted + "\n")

            f.write("\n" + "=" * 50 + "\n")
            available = sum(1 for r in results if r and r["status"] == "available")
            registered = sum(1 for r in results if r and r["status"] == "registered")

            if show_available:
                f.write(f"Available: {available}\n")
            if show_registered:
                f.write(f"Registered: {registered}\n")
            f.write("=" * 50 + "\n")

        eprint(f"\nOutput saved to: {output_file}")
    except IOError as e:
        eprint(f"\nError: Failed to write output file: {e}")


def check_domains(keyword, tlds, show_registered=True, show_available=True, max_workers=MAX_WORKERS, json_mode=False, output_file=None):
    """
    Check availability of domains with given keyword and TLDs

    Args:
        keyword: Domain keyword
        tlds: List of TLDs to check
        show_registered: Whether to display registered domains
        show_available: Whether to display available domains
        max_workers: Maximum number of concurrent workers
        json_mode: Output in JSON format
        output_file: Optional output file path
    """
    global shutdown_flag

    domains = [f"{keyword}{tld}" for tld in tlds]

    if not json_mode:
        eprint(f"Checking {len(domains)} domains...\n")

    results = []

    try:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all tasks
            future_to_domain = {executor.submit(check_domain_availability, domain, show_registered, show_available): domain for domain in domains}

            # Process results as they complete
            try:
                for future in as_completed(future_to_domain):
                    if shutdown_flag:
                        eprint("\n[!] Cancelling remaining tasks...")
                        executor.shutdown(wait=False, cancel_futures=True)
                        break

                    try:
                        result = future.result(timeout=1)
                        if result:
                            results.append(result)
                            # Only print to console if not in JSON mode or if outputting to file
                            if not json_mode:
                                formatted = format_result(result)
                                if formatted:
                                    print(formatted)
                    except Exception as e:
                        if shutdown_flag:
                            break
                        domain = future_to_domain[future]
                        error_result = {"domain": domain, "status": "error", "error": str(e), "expiry_date": None}
                        results.append(error_result)
                        if not json_mode:
                            print(f"[error] {domain} - {str(e)}")
            except KeyboardInterrupt:
                shutdown_flag = True
                eprint("\n[!] Interrupt received. Cancelling tasks...")
                executor.shutdown(wait=False, cancel_futures=True)

    except KeyboardInterrupt:
        shutdown_flag = True
        eprint("\n[!] Execution interrupted by user")

    # Handle output
    if shutdown_flag:
        eprint(f"\n[!] Stopped early. Processed {len(results)} out of {len(domains)} domains")

    if results:  # Only output if we have results
        if output_file:
            if json_mode:
                output_json(results, output_file)
            else:
                output_plain_text(results, output_file, show_registered, show_available)
        elif json_mode:
            output_json(results, None)


def main():
    """Main function"""
    # Register signal handler for graceful shutdown
    signal.signal(signal.SIGINT, signal_handler)

    parser = argparse.ArgumentParser(
        description="Domain Availability Checker - Check if domains are available for registration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
        
Examples:
    # Check with default TLDs
    %(prog)s -k example -dt
    
    # Check with all IANA TLDs
    %(prog)s -k example -it
    
    # Check with custom TLD file
    %(prog)s -k example -ft tlds.txt
    
    # Show only available domains
    %(prog)s -k example -dt -a
    
    # Show only registered domains
    %(prog)s -k example -dt -na
    
    # Output as JSON to console
    %(prog)s -k example -dt -j
    
    # Save JSON to file
    %(prog)s -k example -it -j -o results.json
    
    # Save plain text to file (auto-generated filename)
    %(prog)s -k example -dt -o
    
    # Save plain text to file (custom filename)
    %(prog)s -k example -dt -o results.txt
        """,
    )

    parser.add_argument("-k", "--keyword", help='Domain keyword to check (e.g., "example") [REQUIRED]', type=str, required=True)

    # TLD source group (mutually exclusive and required)
    tld_group = parser.add_mutually_exclusive_group(required=True)

    tld_group.add_argument("-dt", "--default-tlds", help="Use default popular TLDs (.com, .org, .net, etc.)", action="store_true")

    tld_group.add_argument("-it", "--iana-tlds", help="Use all TLDs from IANA registry", action="store_true")

    tld_group.add_argument("-ft", "--file-tlds", help="File containing list of TLDs to check", type=str, metavar="FILE")

    filter_group = parser.add_mutually_exclusive_group()

    filter_group.add_argument("-a", "--available-only", help="Show only available domains (hide registered ones)", action="store_true")

    filter_group.add_argument("-na", "--not-available", help="Show only registered domains (hide available ones)", action="store_true")

    parser.add_argument("-w", "--workers", help=f"Maximum number of concurrent checks (default: {MAX_WORKERS})", type=int, default=MAX_WORKERS, metavar="N")

    parser.add_argument("-j", "--json", help="Output results in JSON format", action="store_true")

    parser.add_argument("-o", "--output", help="Save output to file (default: KEYWORD-tlds.txt or KEYWORD-tlds.json)", nargs="?", const="", type=str, metavar="FILE")

    args = parser.parse_args()

    # Generate default output filename if -o is used without value
    if args.output == "":
        extension = ".json" if args.json else ".txt"
        args.output = f"{args.keyword}-tlds{extension}"

    # Always print banner to stderr
    print_banner()

    # Check dependencies
    check_dependencies()

    # Variable to track temp file for cleanup
    temp_file = None

    try:
        # Load TLDs based on selected option
        if args.default_tlds:
            tlds = DEFAULT_TLDS
            if not args.json:
                eprint(f"Using default TLDs: {', '.join(DEFAULT_TLDS)}")

        elif args.iana_tlds:
            tlds, temp_file = fetch_iana_tlds(args.json)

        elif args.file_tlds:
            if not Path(args.file_tlds).exists():
                eprint(f"Error: TLD file not found: {args.file_tlds}")
                sys.exit(1)
            tlds = load_tlds_from_file(args.file_tlds)
            if not args.json:
                eprint(f"Using custom TLD file: {args.file_tlds}")

        if not tlds:
            eprint(f"Error: No TLDs to check")
            sys.exit(1)

        # Determine what to show based on arguments
        show_registered = not args.available_only  # Show registered unless -a is used
        show_available = not args.not_available  # Show available unless -na is used

        # Check domains
        check_domains(args.keyword, tlds, show_registered, show_available, args.workers, args.json, args.output)

    except KeyboardInterrupt:
        eprint("\n[!] Execution interrupted by user")
        sys.exit(130)  # Standard exit code for SIGINT
    finally:
        # Clean up temporary file if created
        if temp_file and os.path.exists(temp_file):
            try:
                os.unlink(temp_file)
                if not args.json and not shutdown_flag:
                    eprint(f"Cleaned up temporary TLD file")
            except Exception as e:
                eprint(f"Warning: Failed to clean up temporary file: {e}")


if __name__ == "__main__":
    main()

