#!/usr/bin/env python3
import requests
import argparse
import sys
from bs4 import BeautifulSoup
from typing import Dict, List, Optional, Tuple


def parse_arguments() -> Tuple[List[str], Optional[str]]:
    """Parse command line arguments for enabled command categories and output file."""
    parser = argparse.ArgumentParser(
        description="Generate Cobalt Strike OPSEC profile for beacon commands",
        epilog='Example: python3 opsec_gen.py -c "API-only,House-keeping Commands,Inline Execute (BOF)" -o opsec_profile.cna'
    )
    parser.add_argument(
        '-c', '--commands',
        help='Beacon command categories to enable (comma delimited). '
             'Options: "API-only", "House-keeping Commands", "Inline Execute (BOF)", '
             '"Post-Exploitation Jobs (Fork&Run)", "Process Execution", '
             '"Process Execution (cmd.exe)", "Process Execution (powershell.exe)", '
             '"Process Injection (Remote)", "Process Injection (Spawn&Inject)", "Service Creation"',
        type=str,
        required=True
    )
    parser.add_argument(
        '-o', '--output',
        help='Output file to save the generated Aggressor Script (optional, defaults to stdout)',
        type=str,
        required=False
    )
    
    args = parser.parse_args()
    enabled_categories = [item.strip() for item in args.commands.split(',')]
    return enabled_categories, args.output


def fetch_opsec_data() -> Dict[str, str]:
    """Fetch and parse OPSEC data from Cobalt Strike documentation."""
    url = "https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/appendix-a_beacon-opsec-considerations.htm"
    
    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()
    except requests.RequestException as e:
        print(f"Error fetching OPSEC data from {url}: {e}", file=sys.stderr)
        sys.exit(1)
    
    soup = BeautifulSoup(response.content, "html.parser")
    content = soup.get_text()
    lines = content.split('\n')
    
    # Define section headers
    sections = [
        "API-only",
        "House-keeping Commands",
        "Inline Execute (BOF)", 
        "Post-Exploitation Jobs (Fork&Run)",
        "Process Execution",
        "Process Execution (cmd.exe)",
        "Process Execution (powershell.exe)",
        "Process Injection (Remote)",
        "Process Injection (Spawn&Inject)",
        "Service Creation"
    ]
    
    opsec_data = {}
    current_section = None
    commands = []
    in_command_section = False
    
    for line in lines:
        line = line.strip()
        if not line:
            continue
        
        # Check if this is a section header
        if line in sections:
            # Save previous section
            if current_section and commands:
                opsec_data[current_section] = '\n'.join(commands)
            
            current_section = line
            commands = []
            in_command_section = False
            continue
        
        # If we're in a section
        if current_section:
            # Skip descriptive text and start capturing after it
            if (line.startswith("The following") or 
                line.startswith("Many Beacon") or
                "built into Beacon" in line or
                "are implemented as" in line or
                "spawn a process" in line or
                "create a service" in line or
                line.startswith("Some people") or
                len(line) > 100):
                in_command_section = True
                continue
            
            # Skip OPSEC advice sections
            if (line.startswith("OPSEC Advice") or
                line.startswith("Use the") or
                line.startswith("Malleable") or
                line.startswith("The memory") or
                line.startswith("The network") or
                "hook" in line.lower() or
                "block gives" in line):
                in_command_section = False
                continue
            
            # Skip subsection headers
            if (line.endswith("Only") or
                line.startswith("Fork&Run") or
                line.startswith("Target Explicit")):
                continue
            
            # Capture commands
            if in_command_section or current_section == "API-only":
                # Filter for command-like lines
                if (len(line) < 80 and  # Reasonable length
                    not line.endswith('.') and  # Not a sentence
                    not line.endswith(':') and  # Not a header
                    not line.startswith('(') and  # Not parenthetical
                    not any(word in line.lower() for word in 
                           ['beacon', 'feature', 'capability', 'dll', 'exe', 'pattern', 'design']) and
                    line not in sections and
                    not line.isdigit()):
                    
                    # Clean up the command
                    clean_command = line.replace('*', '').strip()
                    if clean_command and len(clean_command) > 0:
                        commands.append(clean_command)
    
    # Save last section
    if current_section and commands:
        opsec_data[current_section] = '\n'.join(commands)
    
    # Debug output
    print(f"# Successfully parsed {len(opsec_data)} sections from documentation:", file=sys.stderr)
    for section, cmds in opsec_data.items():
        cmd_list = cmds.split('\n')
        print(f"#   {section}: {len(cmd_list)} commands", file=sys.stderr)
    
    return opsec_data


def generate_command_config(opsec_data: Dict[str, str], enabled_categories: List[str]) -> Dict[str, str]:
    """Generate command configuration based on enabled categories."""
    command_config = {}
    
    for category, commands_text in opsec_data.items():
        # Determine if this category should be enabled
        action = "block"
        for enabled_category in enabled_categories:
            if enabled_category.lower() in category.lower():
                action = "true"
                break
        
        # Extract individual commands from the text
        commands = [cmd.strip().replace("*", "") for cmd in commands_text.splitlines() if cmd.strip()]
        
        for command in commands:
            if command:  # Skip empty commands
                command_config[command] = action
    
    return command_config


def generate_aggressor_script(command_config: Dict[str, str]) -> str:
    """Generate the Aggressor Script output."""
    script_lines = []
    
    # Add header comment
    script_lines.append("# Generated OPSEC Profile for Cobalt Strike")
    script_lines.append("# Commands configuration")
    script_lines.append("")
    
    # Generate command configurations grouped by category
    current_category = None
    for category, commands_text in fetch_opsec_data().items():
        script_lines.append(f"# TTP: {category}")
        commands = [cmd.strip().replace("*", "") for cmd in commands_text.splitlines() if cmd.strip()]
        
        for command in commands:
            if command and command in command_config:
                script_lines.append(f'%commands["{command}"] = "{command_config[command]}";')
        
        script_lines.append("")
    
    # Add the configuration and alias code
    script_lines.extend([
        "# Configure blocked commands",
        "foreach $key (sorta(keys(%commands))) {",
        "    if (%commands[$key] eq \"block\") {",
        "        alias($key, {",
        "            berror($1, \"This command's execution has been blocked. Remove the opsec profile to run the command.\");",
        "        });",
        "    }",
        "}",
        "",
        "# Add opsec command to check current settings",
        "beacon_command_register(\"opsec\", \"Show the settings of the loaded opsec profile\",",
        "    \"Synopsis: opsec\\n\\n\" .",
        "    \"Displays a list of command settings for the currently loaded opsec profile.\");",
        "",
        "alias(\"opsec\", {",
        "    blog($1, \"The current opsec profile has the following command settings:\");",
        "    foreach $key (sorta(keys(%commands))) {",
        "        blog2($1, $key . \" - \" . %commands[$key]);",
        "    }",
        "});"
    ])
    
    return "\n".join(script_lines)


def main():
    """Main execution function."""
    print("# Cobalt Strike OPSEC Profile Generator", file=sys.stderr)
    print("# FOR LEGITIMATE PENETRATION TESTING USE ONLY", file=sys.stderr)
    print("", file=sys.stderr)
    
    enabled_categories, output_file = parse_arguments()
    print(f"# Enabled categories: {', '.join(enabled_categories)}", file=sys.stderr)
    
    opsec_data = fetch_opsec_data()
    print(f"# Found {len(opsec_data)} TTP categories", file=sys.stderr)
    
    command_config = generate_command_config(opsec_data, enabled_categories)
    print(f"# Generated configuration for {len(command_config)} commands", file=sys.stderr)
    
    # Generate the Aggressor Script
    aggressor_script = generate_aggressor_script(command_config)
    
    # Output to file or stdout
    if output_file:
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(aggressor_script)
            print(f"# OPSEC profile saved to: {output_file}", file=sys.stderr)
        except IOError as e:
            print(f"# Error writing to file {output_file}: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print("", file=sys.stderr)
        print(aggressor_script)


if __name__ == "__main__":
    main()
