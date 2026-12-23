"""Run what the proof sends over a private virtio port: lines of `NUMBER BASE64`, answered with `NUMBER CODE BASE64`.

Each script runs at once and on its own, so cases that run side by side do not wait for each other.
"""
import base64, subprocess, threading

subprocess.Popen(["python3", "-u", "/payload/node/watch.py"], stdin=subprocess.DEVNULL)
port = open("/dev/virtio-ports/proof", "r+b", buffering=0)
writing = threading.Lock()


def say(line):
    data = line.encode() + b"\n"
    with writing:
        while data:
            data = data[port.write(data):]


def run(number, script):
    done = subprocess.run(["bash", "-c", script], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    say(f"{number} {done.returncode} {base64.b64encode(done.stdout).decode()}")


say("READY " + open("/proc/sys/kernel/random/boot_id").read().strip())
rest = b""
while True:
    rest += port.read(65536)
    *lines, rest = rest.split(b"\n")
    for line in lines:
        number, _, text = line.decode().partition(" ")
        threading.Thread(target=run, args=(number, base64.b64decode(text).decode()), daemon=True).start()
