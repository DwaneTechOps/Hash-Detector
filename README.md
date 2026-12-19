# HashDetect
[![HashDetect Automated Tests](https://github.com/DwaneTechOps/Hash-Detector/actions/workflows/tests.yml/badge.svg?branch=master)](https://github.com/DwaneTechOps/Hash-Detector/actions/workflows/tests.yml)
A Python-based hash identification and dictionary verification tool developed by DwaneTechOps.

## Overview

HashDetect analyses hash values to identify potential hashing algorithms using a signature-based detection engine. It also supports dictionary-based verification to help distinguish between possible hash types.

## Features

- Automatic hash identification
- Detection of multiple possible hash algorithms
- Signature-based detection using JSON
- Hashcat mode identification
- John the Ripper format identification
- Default dictionary support
- Custom dictionary support
- Plaintext verification for supported algorithms
- Confidence classification

## Requirements

- Python 3
- Git (optional, for cloning the repository)

## Installation

Clone the repository:

```bash
git clone https://github.com/DwaneTechOps/Hash-Detector.git
cd Hash-Detector
```

## Usage

Run the application:

```bash
python hashdetect.py
```

On Windows, you can also use:

```powershell
py hashdetect.py
```

Enter the hash you wish to analyse.

When prompted for a dictionary path, press Enter to use the default dictionary or provide the path to a custom dictionary file.

## Supported Hash Types

Examples include:

- MD5
- SHA-1
- SHA-256
- SHA-512
- NTLM

Hash identification does not necessarily confirm the original algorithm, as multiple algorithms can produce hashes with similar characteristics.

## Dictionary Support

HashDetect currently includes small dictionaries for demonstration and testing purposes. Users can also supply their own dictionary files.

## Project Structure

```text
Hash-Detector/
├── hashdetect.py
├── signatures/
├── wordlists/
├── tests/
├── README.md
├── LICENSE
└── .gitignore
```

## Ethical Use

HashDetect is intended for educational purposes, cybersecurity research, authorised security assessments and password auditing.

Only use this tool against hashes and systems that you own or have explicit permission to assess.

## Development Roadmap

### Completed

- [x] Signature-based hash identification
- [x] Default and custom dictionary support
- [x] Hashcat and John the Ripper format mapping
- [x] Automated testing
- [x] GitHub Actions continuous integration
- [x] First public release (v0.1.0)

### Planned

- [ ] Interactive dictionary selection menu
- [ ] Automatic dictionary discovery
- [ ] Improved error handling
- [ ] Expanded hash signature database
- [ ] Additional verification capabilities
- [ ] Improved command-line interface

## Author

DwaneTechOps

## Project Status

Active development.
