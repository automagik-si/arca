"""Print what the watcher saw from byte OFFSET on, once it has looked again since this call began."""
import sys, time

asked, until = time.time(), time.monotonic() + 10
awake = False
while not awake and time.monotonic() < until:
    try:
        with open("/run/proof/watching") as file:
            awake = float(file.read()) > asked
    except FileNotFoundError:
        pass
    if not awake:
        time.sleep(0.02)
print("awake" if awake else "asleep")
try:
    with open("/run/proof/watch") as file:
        file.seek(int(sys.argv[1]))
        print(file.read(), end="")
except FileNotFoundError:
    pass
