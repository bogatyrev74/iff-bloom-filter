# Friend or foe with a Bloom filter

**Full article (German): [bogatyrev.de/iff.html](https://bogatyrev.de/iff.html)**

The headquarters turns the secret keys of all friends into time-based HMAC tokens and stores them in a
Bloom filter. Only this bitmap goes to the checking device, never the keys.

The answer is asymmetric: one 0 bit means **foe, 100 % certain**. Only 1 bits mean **friend**, with an
error rate of one in a million by default.

```
sudo apt install g++ libssl-dev
g++ -std=c++17 main.cpp -o iff_system -lssl -lcrypto
./iff_system --init -k MY-KEY-A MY-KEY-B
./iff_system --check -k MY-KEY-A SPY-KEY MY-KEY-B -q
```

`-f file.txt` reads the keys from a file, one per line.

**Good to know:** tokens are valid for one 30-second window. After that the matrix has to be created
again, otherwise friends are rejected too. With `-k`, keys must not start with a digit. This is a
demonstration of the idea, for peaceful purposes only.

## License

[MIT](LICENSE) · Alexander Bogatyrev · [bogatyrev.de](https://bogatyrev.de)
