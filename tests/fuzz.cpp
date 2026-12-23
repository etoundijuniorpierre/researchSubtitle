// Fuzzing du noyau : mute des fichiers valides et verifie qu'aucune entree ne le fait planter.
#define SUBGUARD_NO_MAIN
#include "../native/guard.cpp"
#include <chrono>
#include <fstream>
#include <iterator>
#include <random>
int main(int argc, char** argv) {
    std::vector<Bytes> seeds;
    for (int i = 3; i < argc; ++i) {
        std::ifstream f(argv[i], std::ios::binary);
        seeds.emplace_back(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    }
    std::mt19937 rng(static_cast<unsigned>(atoi(argv[1])));
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(atoi(argv[2]));
    size_t runs = 0, ok = 0;
    while (std::chrono::steady_clock::now() < end) {
        Bytes b = seeds[rng() % seeds.size()];
        for (unsigned k = rng() % 12; k--;) {
            if (b.empty()) break;
            const size_t at = rng() % b.size();
            switch (rng() % 5) {
                case 0: b[at] = static_cast<uint8_t>(rng()); break;
                case 1: b[at] ^= static_cast<uint8_t>(1u << (rng() % 8)); break;
                case 2: b.resize(at); break;
                case 3: b.insert(b.begin() + static_cast<ptrdiff_t>(at), rng() % 40, static_cast<uint8_t>(rng())); break;
                default: b[at] = "<>{}\\:,-\n[]0"[rng() % 12];
            }
        }
        ++runs;
        try { process(b, rng() % 2 ? 1252 : 932, rng() % 2); ++ok; } catch (const Refused&) {}
    }
    std::printf("%zu runs, %zu acceptes, 0 plantage\n", runs, ok);
}
