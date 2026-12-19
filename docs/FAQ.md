# Frequently asked questions

**Is my transaction valid before it is final?**
It is in a block and most operations take effect at once. Operations that
release value, delete data or release keys wait for finality (LDF).

**What does "grade" mean?**
How many independent consensuses have echoed a final checkpoint under their
own finality. Finality never waits for the grade; high-value releases to
other chains ask for an echo from a different consensus family.

**What happens if one of the lanes stops?**
Blocks go on as provisional, finality pauses, and operations that need
finality wait. When the lane returns, a catch-up lock closes the provisional
stretch. One lane alone never makes a block final.

**What if the echo domains stop?**
Finality goes on; only the grade stays at `dual`.

**Is my data on the chain?**
Only its record is. The data itself sits on the validators' disks, encrypted
when it is sealed.

**What is the text under an NFT?**
The content written as plain text. It is the data itself, not instructions
for rebuilding it: the content comes back from it byte for byte.

**Where is the QR video stored?**
Nowhere. The viewing device makes it on the spot.

**What if I lose my 24 words?**
A device that still holds its key file keeps spending, but only the root key,
which the words derive, changes the account policy. If you set up guardian
shares, they rebuild your data key, so your sealed data opens again; they
never rebuild the words. With neither the words nor guardian shares, your
sealed data cannot be opened.

**Can I run a node or Garden on one device?**
Not the testnet: it is a multi-device network. A Garden, yes: it is an
isolated `PoA` network, every member is a validator, and a Garden of one
device produces blocks (`garden_one_device_produces_blocks`).

**Can I take back content I shared?**
You can revoke the grant (`bud storage revoke`). To change the key as well,
store the content again as a new sealed object and delete the old one. No
system can stop someone who already took the key and copied the content.

**Can I hide content I made public?**
Serving stops and a new sealed object takes its place (`bud storage reseal`).
Copies already downloaded cannot be called back.

**Do I need to run a relayer?**
No. Carriage is part of block production; a relayer is an optional service.
