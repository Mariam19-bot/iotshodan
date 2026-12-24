mkdir -p ~/Desktop/cylab

cd ~/Desktop/cylab

python3 -m venv venv

source venv/bin/activate

pip install shodan

nano iotshodan2.py

SHODAN_API_KEY = "paste_your_key_here"

python3 iotshodan2.py
