#!/bin/bash
# IoT Security Scanner - Setup Script

set -e

echo "========================================="
echo "IoT Security Scanner - Setup"
echo "========================================="
echo ""

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

# Check Python version
echo -e "${YELLOW}[1/7]${NC} Checking Python version..."
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}Error: Python 3 is not installed${NC}"
    exit 1
fi

PYTHON_VERSION=$(python3 --version | cut -d' ' -f2)
echo -e "${GREEN}✓${NC} Python $PYTHON_VERSION found"

# Check Nmap
echo -e "${YELLOW}[2/7]${NC} Checking Nmap installation..."
if ! command -v nmap &> /dev/null; then
    echo -e "${RED}Error: Nmap is not installed${NC}"
    echo "Please install Nmap:"
    echo "  - Ubuntu/Debian: sudo apt-get install nmap"
    echo "  - macOS: brew install nmap"
    echo "  - Windows: choco install nmap"
    exit 1
fi

NMAP_VERSION=$(nmap --version | head -n1)
echo -e "${GREEN}✓${NC} $NMAP_VERSION found"

# Create virtual environment
echo -e "${YELLOW}[3/7]${NC} Creating virtual environment..."
if [ ! -d "venv" ]; then
    python3 -m venv venv
    echo -e "${GREEN}✓${NC} Virtual environment created"
else
    echo -e "${GREEN}✓${NC} Virtual environment already exists"
fi

# Activate virtual environment
echo -e "${YELLOW}[4/7]${NC} Activating virtual environment..."
source venv/bin/activate
echo -e "${GREEN}✓${NC} Virtual environment activated"

# Install dependencies
echo -e "${YELLOW}[5/7]${NC} Installing Python dependencies..."
pip install --upgrade pip > /dev/null 2>&1
pip install -r requirements.txt > /dev/null 2>&1
echo -e "${GREEN}✓${NC} Dependencies installed"

# Create necessary directories
echo -e "${YELLOW}[6/7]${NC} Creating necessary directories..."
mkdir -p data logs reports
echo -e "${GREEN}✓${NC} Directories created (data, logs, reports)"

# Setup environment file
echo -e "${YELLOW}[7/7]${NC} Setting up environment configuration..."
if [ ! -f ".env" ]; then
    cp .env.example .env
    echo -e "${GREEN}✓${NC} .env file created from template"
    echo -e "${YELLOW}⚠${NC}  Please edit .env and add your Shodan API key"
else
    echo -e "${GREEN}✓${NC} .env file already exists"
fi

echo ""
echo "========================================="
echo -e "${GREEN}Setup Complete!${NC}"
echo "========================================="
echo ""
echo "Next steps:"
echo "  1. Edit .env and add your Shodan API key (optional)"
echo "  2. Activate the virtual environment:"
echo "     source venv/bin/activate"
echo "  3. Run a scan:"
echo "     python src/cli.py scan 192.168.1.0/24"
echo "  4. Generate a report:"
echo "     python src/cli.py report"
echo ""
echo "For more information, see README.md"
echo ""
