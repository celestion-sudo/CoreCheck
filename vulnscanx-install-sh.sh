#!/bin/bash
# VulnScanX Installation Script for Linux
# Supports: Debian/Ubuntu, RHEL/CentOS/Fedora, Arch Linux

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo "=========================================="
echo "  VulnScanX Installation Script"
echo "=========================================="
echo ""

# Check if running as root for system-wide install
if [ "$EUID" -ne 0 ]; then
    echo -e "${YELLOW}Note: Running without root. System-wide install requires sudo.${NC}"
    SUDO="sudo"
else
    SUDO=""
fi

# Detect distribution
detect_distro() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        echo "$ID"
    elif [ -f /etc/redhat-release ]; then
        echo "rhel"
    elif [ -f /etc/arch-release ]; then
        echo "arch"
    else
        echo "unknown"
    fi
}

DISTRO=$(detect_distro)
echo "Detected distribution: $DISTRO"

# Install dependencies
install_deps() {
    echo ""
    echo "Installing dependencies..."
    
    case "$DISTRO" in
        ubuntu|debian)
            $SUDO apt-get update
            $SUDO apt-get install -y binutils python3 python3-pip
            ;;
        rhel|centos|fedora|rocky|almalinux)
            $SUDO dnf install -y binutils python3 python3-pip || \
            $SUDO yum install -y binutils python3 python3-pip
            ;;
        arch|manjaro)
            $SUDO pacman -Sy --needed binutils python python-pip
            ;;
        *)
            echo -e "${RED}Unsupported distribution. Please install manually:${NC}"
            echo "  - binutils (for readelf, objdump, strings)"
            echo "  - python3 (3.8 or newer)"
            exit 1
            ;;
    esac
    
    echo -e "${GREEN}Dependencies installed successfully.${NC}"
}

# Install VulnScanX
install_vulnscanx() {
    echo ""
    echo "Installing VulnScanX..."
    
    # Make script executable
    chmod +x "$SCRIPT_DIR/vulnscanx.py"
    
    # Option 1: System-wide install
    read -p "Install system-wide? (requires root) [y/N]: " choice
    if [[ "$choice" =~ ^[Yy]$ ]]; then
        if [ "$EUID" -ne 0 ]; then
            sudo cp "$SCRIPT_DIR/vulnscanx.py" /usr/local/bin/vulnscanx
            sudo chmod 755 /usr/local/bin/vulnscanx
        else
            cp "$SCRIPT_DIR/vulnscanx.py" /usr/local/bin/vulnscanx
            chmod 755 /usr/local/bin/vulnscanx
        fi
        echo -e "${GREEN}Installed to /usr/local/bin/vulnscanx${NC}"
    else
        # Local install
        mkdir -p "$HOME/.local/bin"
        cp "$SCRIPT_DIR/vulnscanx.py" "$HOME/.local/bin/vulnscanx"
        chmod +x "$HOME/.local/bin/vulnscanx"
        
        # Add to PATH if needed
        if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
            echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"
            echo -e "${YELLOW}Added ~/.local/bin to PATH in .bashrc${NC}"
        fi
        echo -e "${GREEN}Installed to $HOME/.local/bin/vulnscanx${NC}"
    fi
}

# Verify installation
verify() {
    echo ""
    echo "Verifying installation..."
    
    if command -v vulnscanx >/dev/null 2>&1; then
        echo -e "${GREEN}VulnScanX is installed!${NC}"
        vulnscanx --version
    else
        echo -e "${YELLOW}Please restart your terminal or run: source ~/.bashrc${NC}"
    fi
}

# Main
main() {
    install_deps
    install_vulnscanx
    verify
    
    echo ""
    echo "=========================================="
    echo -e "${GREEN}  Installation Complete!${NC}"
    echo "=========================================="
    echo ""
    echo "Quick start:"
    echo "  vulnscanx --help              # Show help"
    echo "  vulnscanx /usr/bin/ls         # Scan a binary"
    echo "  vulnscanx --system            # System security scan"
    echo "  vulnscanx -f html -o report.html .  # Generate HTML report"
    echo ""
}

main