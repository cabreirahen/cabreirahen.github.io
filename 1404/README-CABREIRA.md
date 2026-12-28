# Cabreira Store · PS4 14.04 Jailbreak

One-button jailbreak for PS4 Firmware 14.04 with GoldHEN.

## Setup

1. **Clone/Download this repository**
2. **Run the Python server:**
   ```bash
   python3 serve_1404.py
   ```
3. **On PS4 (14.04):**
   - Open Browser
   - Go to: `http://<your-pc-ip>:8000`
   - Press **JB** button when ready
   - Follow the 7 stages (progress bar shows each step)

## Requirements

- PS4 on FW 14.04
- Python 3.x
- PC and PS4 on same network

## Support

**Precisa de ajuda?** Entre em contato:
- **WhatsApp:** (48) 98822-3759
- **Email:** contatofattoprodutora@gmail.com

## Credits & Attribution

**Original Framework:** [saudid0s/1404hen](https://github.com/saudid0s/1404hen)
- Exploit chain and core vulnerability research
- PS4 14.04 offset tables and kernel primitives

**Cabreira Adaptations:**
- Python server rewrite (`serve_1404.py`) - new implementation
- UI improvements (`index.html`) - new interface
- Variable refactoring and optimization across codebase

**Exploit Developers:**
- Exploit: raw13g
- GoldHEN: SiSTR0
- Bootstrap & primitives: saudid0s, raw13g community

## License

MIT License — Free for personal and commercial use.

This project includes refactored and adapted code from saudid0s/1404hen
with proper attribution. See LICENSE file for details.
