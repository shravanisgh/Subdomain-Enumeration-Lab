import socket
from datetime import datetime


def load_wordlist(file_path):
    """
    Load subdomains from wordlist.
    """
    try:
        with open(file_path, "r") as file:
            return [line.strip() for line in file if line.strip()]
    except FileNotFoundError:
        print(f"[ERROR] Wordlist file not found: {file_path}")
        return []


def enumerate_subdomains(domain, wordlist):
    """
    Discover valid subdomains using DNS resolution.
    """
    discovered = []

    print("\n[+] Starting Subdomain Enumeration...\n")

    for sub in wordlist:
        candidate = f"{sub}.{domain}"

        try:
            ip_address = socket.gethostbyname(candidate)

            print(f"[FOUND] {candidate} --> {ip_address}")

            discovered.append({
                "subdomain": candidate,
                "ip": ip_address
            })

        except socket.gaierror:
            pass

    return discovered


def calculate_recon_rating(total_found):
    """
    Basic rating system.
    """
    if total_found <= 2:
        return "LOW"

    elif total_found <= 5:
        return "MEDIUM"

    else:
        return "HIGH"


def generate_report(domain, results):
    """
    Save findings to report file.
    """

    report_name = "enum_report.txt"

    rating = calculate_recon_rating(len(results))

    with open(report_name, "w") as report:

        report.write("=" * 50 + "\n")
        report.write("SUBDOMAIN ENUMERATION REPORT\n")
        report.write("=" * 50 + "\n\n")

        report.write(f"Target Domain: {domain}\n")
        report.write(f"Scan Date: {datetime.now()}\n\n")

        report.write("Discovered Subdomains:\n")
        report.write("-" * 30 + "\n")

        if results:

            for index, item in enumerate(results, start=1):
                report.write(
                    f"{index}. {item['subdomain']} "
                    f"({item['ip']})\n"
                )

        else:
            report.write("No subdomains discovered.\n")

        report.write("\n")
        report.write(f"Total Found: {len(results)}\n")
        report.write(f"Recon Rating: {rating}\n")
        report.write("\n")
        report.write("=" * 50 + "\n")

    print(f"\n[+] Report saved as: {report_name}")


def display_summary(results):
    """
    Print scan summary.
    """

    print("\n" + "=" * 50)
    print("SCAN SUMMARY")
    print("=" * 50)

    print(f"Total Subdomains Found: {len(results)}")

    rating = calculate_recon_rating(len(results))

    print(f"Recon Rating: {rating}")

    print("=" * 50)


def main():

    print("=" * 50)
    print("SUBDOMAIN ENUMERATION LAB")
    print("=" * 50)

    domain = input("\nEnter target domain: ").strip()

    wordlist = load_wordlist("wordlist.txt")

    if not wordlist:
        return

    results = enumerate_subdomains(domain, wordlist)

    display_summary(results)

    generate_report(domain, results)


if __name__ == "__main__":
    main()