import argparse
import time
import math
import os
import sys
import hashlib
import platform
import subprocess
import matplotlib
from collections import Counter, deque

try:
    import dpkt
except Exception:
    print("Missing dpkt: pip install dpkt")
    raise

try:
    import psutil
except Exception:
    psutil = None

try:
    import cupy as cp
    HAS_CUPY = True
except Exception:
    HAS_CUPY = False

try:
    import matplotlib.pyplot as plt
    HAS_MPL = True
except Exception:
    HAS_MPL = False


# Fixacia na jedno CPU jadro

def pin_to_single_core(core_id=0):
    if psutil is None:
        print("Warning: psutil nie je dostupny, fixacia jadra sa nevykona.")
        return False
    try:
        proc = psutil.Process(os.getpid())
        proc.cpu_affinity([core_id])
        print(f"[INFO] Proces fixovany na CPU jadro {core_id}")
        return True
    except AttributeError:
        print("Warning: cpu_affinity nie je podporovane na tomto OS (macOS?).")
        return False
    except Exception as e:
        print(f"Warning: Fixacia jadra zlyhala: {e}")
        return False


def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def compute_stats(values):
    if not values:
        return {'mean': None, 'min': None, 'max': None, 'std': None}
    n    = len(values)
    mean = sum(values) / n
    std  = math.sqrt(sum((x - mean) ** 2 for x in values) / (n - 1)) if n > 1 else 0.0
    return {
        'mean': round(mean, 6),
        'min':  round(min(values), 6),
        'max':  round(max(values), 6),
        'std':  round(std, 6)
    }

def encode_pattern(pattern):
    
    if b"." not in pattern:
        return pattern
    parts = pattern.split(b".")
    result = b""
    for part in parts:
        result += bytes([len(part)]) + part
    result += b"\x00"
    return result

def decode_pattern(pattern):
    
    if not pattern:
        return ""
    try:
        if all(32 <= b < 127 for b in pattern):
            return pattern.decode('ascii', errors='replace')

        parts = []
        i = 0
        while i < len(pattern):
            length = pattern[i]
            if length == 0:
                break
            if i + 1 + length > len(pattern):
                return pattern.decode('latin1', errors='replace')
            parts.append(pattern[i+1:i+1+length].decode('ascii', errors='replace'))
            i += 1 + length
        if parts:
            return ".".join(parts)
    except Exception:
        pass
    return pattern.decode('latin1', errors='replace')


def load_payloads(pcap_path, max_packets=None, dns_port=53, transport="udp"):
    payloads = []
    with open(pcap_path, 'rb') as f:
        pcap = dpkt.pcap.Reader(f)
        for i, (ts, buf) in enumerate(pcap):
            if max_packets and len(payloads) >= max_packets:
                break
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                if not isinstance(eth.data, dpkt.ip.IP):
                    continue
                ip = eth.data

                if transport in ("udp", "both") and isinstance(ip.data, dpkt.udp.UDP):
                    udp = ip.data
                    if udp.sport != dns_port and udp.dport != dns_port:
                        continue
                    payload = udp.data or b""
                    if payload:
                        payloads.append(payload)

                
                elif transport in ("tcp", "both") and isinstance(ip.data, dpkt.tcp.TCP):
                    tcp_pkt = ip.data
                    if tcp_pkt.sport != dns_port and tcp_pkt.dport != dns_port:
                        continue
                    tcp_data = tcp_pkt.data or b""
                    if len(tcp_data) < 3:
                        continue
                    dns_len = int.from_bytes(tcp_data[:2], 'big')
                    dns_payload = tcp_data[2:2 + dns_len]
                    if dns_payload:
                        payloads.append(dns_payload)

            except Exception:
                continue
    return payloads


# AHO-CORASICK AUTOMAT

class AhoCorasick:
    def __init__(self, patterns):
        self.goto    = [{}]
        self.failure = [0]
        self.output  = [[]]
        self.patterns = patterns
        self._build(patterns)

    def _build(self, patterns):
        for pat_idx, pattern in enumerate(patterns):
            current = 0
            for byte in pattern:
                if byte not in self.goto[current]:
                    self.goto[current][byte] = len(self.goto)
                    self.goto.append({})
                    self.failure.append(0)
                    self.output.append([])
                current = self.goto[current][byte]
            self.output[current].append(pat_idx)

        queue = deque()
        for byte, state in self.goto[0].items():
            self.failure[state] = 0
            queue.append(state)

        while queue:
            current = queue.popleft()
            for byte, next_state in self.goto[current].items():
                queue.append(next_state)
                failure = self.failure[current]
                while failure != 0 and byte not in self.goto[failure]:
                    failure = self.failure[failure]
                self.failure[next_state] = self.goto[failure].get(byte, 0)
                if self.failure[next_state] == next_state:
                    self.failure[next_state] = 0
                self.output[next_state] += self.output[self.failure[next_state]]


# GPU kernely


# Naive Search
GPU_NAIVE_KERNEL_FIRST = r'''
extern "C" __global__
void search_multi_pattern_first(
    const unsigned char* data,
    const long long*     pkt_offsets,
    const int            n_packets,
    const unsigned char* patterns,
    const int*           pat_offsets,
    const int            n_patterns,
    int*                 out
) {
    int idx = blockDim.x * blockIdx.x + threadIdx.x;
    if (idx >= n_packets) return;

    long long pkt_start = pkt_offsets[idx];
    long long pkt_end   = pkt_offsets[idx + 1];
    const unsigned char* pkt = data + pkt_start;
    int pkt_len = (int)(pkt_end - pkt_start);

    for (int pi = 0; pi < n_patterns; pi++) {
        int pat_start = pat_offsets[pi];
        int pat_len   = pat_offsets[pi + 1] - pat_start;
        const unsigned char* pat = patterns + pat_start;
        if (pat_len > pkt_len) continue;
        for (int i = 0; i <= pkt_len - pat_len; i++) {
            int ok = 1;
            for (int j = 0; j < pat_len; j++) {
                if (pkt[i + j] != pat[j]) { ok = 0; break; }
            }
            if (ok) { out[idx] = pi; return; } 
        }
    }
    out[idx] = -1;
}
'''

# Aho-Corasick
GPU_AC_KERNEL_FIRST = r'''
extern "C" __global__
void search_ahocorasick_first(
    const unsigned char* data,
    const long long*     pkt_offsets,
    const int            n_packets,
    const int*           goto_table,
    const int*           failure,
    const int*           output_pat,
    int*                 out
) {
    int idx = blockDim.x * blockIdx.x + threadIdx.x;
    if (idx >= n_packets) return;

    long long pkt_start = pkt_offsets[idx];
    long long pkt_end   = pkt_offsets[idx + 1];
    const unsigned char* pkt = data + pkt_start;
    int pkt_len = (int)(pkt_end - pkt_start);

    int current = 0;
    for (int i = 0; i < pkt_len; i++) {
        int byte = (int)pkt[i];
        while (current != 0 && goto_table[current * 256 + byte] == -1) {
            current = failure[current];
        }
        int next = goto_table[current * 256 + byte];
        if (next != -1) current = next;
        if (output_pat[current] != -1) {
            out[idx] = output_pat[current];
            return; 
        }
    }
    out[idx] = -1;
}
'''


# Konverzia AC automatu do GPU poli

def ac_to_gpu_arrays(ac):
    n_states   = len(ac.goto)
    goto_flat  = [-1] * (n_states * 256)
    failure    = ac.failure[:]
    output_pat = [-1] * n_states

    for state in range(n_states):
        for byte, next_state in ac.goto[state].items():
            goto_flat[state * 256 + byte] = next_state
        if ac.output[state]:
            output_pat[state] = ac.output[state][0]

    return goto_flat, failure, output_pat


# CPU Naive Search

def cpu_naive_search(payloads, patterns):
    start        = time.perf_counter()
    matches      = 0
    pattern_hits = Counter()

    for payload in payloads:
        for pat in patterns:
            if pat in payload:
                pattern_hits[pat] += 1
                matches += 1
                break  # FIRST MATCH

    elapsed = time.perf_counter() - start
    return {
        'method':       'cpu_naive',
        'elapsed_s':    elapsed,
        'packets':      len(payloads),
        'matches':      matches,
        'pattern_hits': {decode_pattern(k): v for k, v in pattern_hits.items()}
    }


# GPU Naive Search

def gpu_naive_search(payloads, patterns):
    if not HAS_CUPY:
        raise RuntimeError("CuPy nie je dostupne")
    if len(payloads) == 0:
        return _empty_gpu_result('gpu_naive')

    t_total_start = time.perf_counter()

    all_bytes   = b"".join(payloads)
    pkt_offsets = _build_offsets(payloads)
    all_pats    = b"".join(patterns)
    pat_offsets = _build_offsets(patterns)

    evt_t_start = cp.cuda.Event()
    evt_t_end   = cp.cuda.Event()
    evt_t_start.record()
    d_data        = cp.asarray(bytearray(all_bytes), cp.uint8)
    d_pkt_offsets = cp.asarray(pkt_offsets,           cp.int64)
    d_patterns    = cp.asarray(bytearray(all_pats),  cp.uint8)
    d_pat_offsets = cp.asarray(pat_offsets,           cp.int32)
    out           = cp.full(len(payloads), -1,       dtype=cp.int32)
    evt_t_end.record()
    evt_t_end.synchronize()
    cuda_transfer_in_ms = cp.cuda.get_elapsed_time(evt_t_start, evt_t_end)

    kernel  = cp.RawKernel(GPU_NAIVE_KERNEL_FIRST, 'search_multi_pattern_first')
    threads = 256
    blocks  = (len(payloads) + threads - 1) // threads

    evt_k_start = cp.cuda.Event()
    evt_k_end   = cp.cuda.Event()
    evt_k_start.record()
    kernel((blocks,), (threads,),
           (d_data, d_pkt_offsets, len(payloads),
            d_patterns, d_pat_offsets, len(patterns), out))
    evt_k_end.record()
    evt_k_end.synchronize()
    cuda_kernel_ms = cp.cuda.get_elapsed_time(evt_k_start, evt_k_end)

    out_cpu = out.get()
    elapsed_total = time.perf_counter() - t_total_start
    matches, pattern_hits = _count_hits(out_cpu, patterns)

    return {
        'method':              'gpu_naive',
        'elapsed_s':           elapsed_total,
        'cuda_transfer_in_ms': round(cuda_transfer_in_ms,  3),
        'cuda_kernel_ms':      round(cuda_kernel_ms,        3),
        'packets':             len(payloads),
        'matches':             matches,
        'pattern_hits':        {decode_pattern(k): v for k, v in pattern_hits.items()}
    }

# GPU Aho-Corasick
def gpu_ahocorasick_search(payloads, patterns, ac=None):
    if not HAS_CUPY:
        raise RuntimeError("CuPy nie je dostupne")
    if len(payloads) == 0:
        return _empty_gpu_result('gpu_ahocorasick'), ac

    if ac is None:
        t_build    = time.perf_counter()
        ac         = AhoCorasick(patterns)
        build_time = time.perf_counter() - t_build
    else:
        build_time = 0.0

    t_total_start                  = time.perf_counter()
    goto_flat, failure, output_pat = ac_to_gpu_arrays(ac)

    all_bytes   = b"".join(payloads)
    pkt_offsets = _build_offsets(payloads)

    evt_t_start = cp.cuda.Event()
    evt_t_end   = cp.cuda.Event()
    evt_t_start.record()
    d_data        = cp.asarray(bytearray(all_bytes), cp.uint8)
    d_pkt_offsets = cp.asarray(pkt_offsets,           cp.int64)
    d_goto        = cp.asarray(goto_flat,            cp.int32)
    d_failure     = cp.asarray(failure,              cp.int32)
    d_output      = cp.asarray(output_pat,           cp.int32)
    out           = cp.full(len(payloads), -1,       dtype=cp.int32)
    evt_t_end.record()
    evt_t_end.synchronize()
    cuda_transfer_in_ms = cp.cuda.get_elapsed_time(evt_t_start, evt_t_end)

    kernel  = cp.RawKernel(GPU_AC_KERNEL_FIRST, 'search_ahocorasick_first')
    threads = 256
    blocks  = (len(payloads) + threads - 1) // threads

    evt_k_start = cp.cuda.Event()
    evt_k_end   = cp.cuda.Event()
    evt_k_start.record()
    kernel((blocks,), (threads,),
           (d_data, d_pkt_offsets, len(payloads),
            d_goto, d_failure, d_output, out))
    evt_k_end.record()
    evt_k_end.synchronize()
    cuda_kernel_ms = cp.cuda.get_elapsed_time(evt_k_start, evt_k_end)

    out_cpu = out.get()
    elapsed_total = time.perf_counter() - t_total_start
    matches, pattern_hits = _count_hits(out_cpu, patterns)

    return {
        'method':              'gpu_ahocorasick',
        'elapsed_s':           elapsed_total,
        'build_time_s':        round(build_time,          6),
        'cuda_transfer_in_ms': round(cuda_transfer_in_ms,  3),
        'cuda_kernel_ms':      round(cuda_kernel_ms,        3),
        'packets':             len(payloads),
        'matches':             matches,
        'pattern_hits':        {decode_pattern(k): v for k, v in pattern_hits.items()}
    }, ac

# Pomocne funkcie
def _build_offsets(items):
    offsets = [0]
    for item in items:
        offsets.append(offsets[-1] + len(item))
    return offsets

def _count_hits(out_cpu, patterns):
    matches      = 0
    pattern_hits = Counter()
    for hit_idx in out_cpu:
        if hit_idx >= 0:
            matches += 1
            pattern_hits[patterns[hit_idx]] += 1
    return matches, pattern_hits

def _empty_gpu_result(method):
    return {
        'method':              method,
        'elapsed_s':           0.0,
        'cuda_transfer_in_ms': 0.0,
        'cuda_kernel_ms':      0.0,
        'packets':             0,
        'matches':             0,
        'pattern_hits':        {}
    }

# Vypis do prikazoveho riadku

def print_run_result(r, stat):
    m = stat['method']
    print(f"\n{'='*60}")
    print(f"  [run {r}] Metoda: {m}")
    print(f"{'='*60}")
    print(f"  Pakety:         {stat['packets']}")
    print(f"  Zhody:          {stat['matches']}")
    print(f"  Celkovy cas:    {stat['elapsed_s']:.6f} s")
    print(f"  PPS:            {stat.get('pps', 0):.2f}")
    print(f"  Bytes/s:        {stat.get('bytes_per_s', 0)}")
    print(f"  Throughput:     {stat.get('throughput_mbps', 0):.2f} Mbit/s")
    if stat.get('build_time_s') is not None:
        print(f"  Cas konstrukcie automatu: {stat['build_time_s']:.6f} s")
    if stat.get('cuda_kernel_ms') is not None:
        t_in = stat['cuda_transfer_in_ms']
        t_k  = stat['cuda_kernel_ms']
        total = t_in + t_k
        pct_in = (t_in / total * 100) if total > 0 else 0
        pct_k  = (t_k  / total * 100) if total > 0 else 0
        print(f"  --- CUDA Events meranie ---")
        print(f"  GPU nacitanie:  {t_in:.3f} ms  ({pct_in:.1f}%)")
        print(f"  GPU vypocet:    {t_k:.3f} ms  ({pct_k:.1f}%)")
    if stat.get('pattern_hits'):
        print(f"  Zasiahute vzory:")
        for pat, cnt in stat['pattern_hits'].items():
            print(f"    '{pat}': {cnt}x")

def print_summary(summary):
    print(f"\n{'='*60}")
    print(f"  SUHRN VYSLEDKOV")
    print(f"{'='*60}")
    for method, stats in summary.items():
        print(f"\n  Metoda: {method}")
        print(f"  {'─'*40}")
        for metric, vals in stats.items():
            if vals['mean'] is not None:
                print(
                    f"  {metric:16s}: "
                    f"mean={vals['mean']:.4f}  "
                    f"min={vals['min']:.4f}  "
                    f"max={vals['max']:.4f}  "
                    f"std={vals['std']:.4f}"
                )

    gpu_methods_in_summary = [m for m in summary if m.startswith('gpu_')]
    if len(gpu_methods_in_summary) >= 2:
        ref_method = max(gpu_methods_in_summary,
                         key=lambda m: summary[m]['elapsed_s']['mean'] or 0)
        ref_mean   = summary[ref_method]['elapsed_s']['mean']
        if ref_mean:
            print(f"\n  {'─'*40}")
            print(f"  SPEEDUP GPU metod (referencia: {ref_method}):")
            for method in gpu_methods_in_summary:
                m_mean = summary[method]['elapsed_s']['mean']
                if m_mean and m_mean > 0:
                    speedup = ref_mean / m_mean
                    print(f"    {method}: {speedup:.2f}x")

    print(f"\n{'='*60}\n")

# Benchmark runner
def run_bench(input_pcap, methods, patterns, runs=3, warmup=1,
              max_packets=None, dns_port=53, transport="udp",
              out_prefix="dns_dpi_compare"):

    t0        = time.perf_counter()
    payloads  = load_payloads(input_pcap, max_packets=max_packets,
                              dns_port=dns_port, transport=transport)
    load_time = time.perf_counter() - t0

    total_bytes = sum(len(p) for p in payloads)

    if len(payloads) == 0:
        print("CHYBA: Ziadne DNS pakety nenajdene.")
        print(f"Skontroluj ci pcap obsahuje {transport.upper()} pakety na porte {dns_port}.")
        sys.exit(1)

    print(f"\n[INFO] Nacitanych paketov: {len(payloads)}, celkovo bajtov: {total_bytes}")
    print(f"[INFO] Priemerna velkost DNS paketu: {total_bytes/len(payloads):.1f} B")
    print(f"[INFO] Transport: {transport.upper()}")
    print(f"[INFO] Cas nacitania PCAP: {load_time:.4f} s")
    print(f"[INFO] Pocet signatur: {len(patterns)}")

    # Aho-Corasick automat
    ac_instance = None
    if 'gpu_ahocorasick' in methods:
        print("[INFO] Zostrojujem Aho-Corasick automat...")
        t_build     = time.perf_counter()
        ac_instance = AhoCorasick(patterns)
        build_time  = time.perf_counter() - t_build
        print(f"[INFO] Automat zostrojeny za {build_time:.6f} s,"
              f" pocet stavov: {len(ac_instance.goto)}")

    results = []

    # Warmup 
    print(f"\n[INFO] Warmup ({warmup} beh/y)...")
    for m in methods:
        t_warmup_start = time.perf_counter()
        for _ in range(warmup):
            try:
                if m == 'cpu_naive':
                    cpu_naive_search(payloads, patterns)
                elif m == 'gpu_naive' and HAS_CUPY:
                    gpu_naive_search(payloads, patterns)
                elif m == 'gpu_ahocorasick' and HAS_CUPY:
                    gpu_ahocorasick_search(payloads, patterns,
                        ac=ac_instance)
            except Exception as e:
                print(f"  Warmup: metoda {m} zlyhala: {e}")
        t_warmup_elapsed = time.perf_counter() - t_warmup_start
        print(f"  Warmup {m}: {t_warmup_elapsed:.4f} s ({warmup} beh/y)")

    # Ostre meranie
    print(f"\n[INFO] Spustam meranie ({runs} beh/y)...")
    for m in methods:
        for r in range(1, runs + 1):
            try:
                if m == 'cpu_naive':
                    stat = cpu_naive_search(payloads, patterns)
                elif m == 'gpu_naive':
                    if not HAS_CUPY:
                        print(f"  Preskakujem {m}: CuPy nie je dostupne")
                        continue
                    stat = gpu_naive_search(payloads, patterns)
                elif m == 'gpu_ahocorasick':
                    if not HAS_CUPY:
                        print(f"  Preskakujem {m}: CuPy nie je dostupne")
                        continue
                    stat, _ = gpu_ahocorasick_search(payloads, patterns,
                        ac=ac_instance)
                else:
                    print(f"  Neznama metoda: {m}")
                    continue

                elapsed = stat['elapsed_s']
                packets = stat['packets']
                pps     = (packets     / elapsed) if elapsed > 0 else 0
                bps     = (total_bytes / elapsed) if elapsed > 0 else 0

                stat['pps']             = round(pps, 2)
                stat['bytes_per_s']     = int(bps)
                stat['throughput_mbps'] = round(bps * 8 / 1_000_000, 2)

                print_run_result(r, stat)
                results.append({'run': r, **stat})

            except Exception as e:
                print(f"  Chyba pri metode {m}, run {r}: {e}")

    # Statisticka agregacia
    agg_by_method = {}
    for rec in results:
        m = rec['method']
        agg_by_method.setdefault(m, {
            'pps': [], 'elapsed_s': [], 'matches': [],
            'throughput_mbps': [],
        })
        agg_by_method[m]['pps'].append(rec['pps'])
        agg_by_method[m]['elapsed_s'].append(rec['elapsed_s'])
        agg_by_method[m]['matches'].append(rec['matches'])
        agg_by_method[m]['throughput_mbps'].append(rec.get('throughput_mbps', 0))

    summary = {
        m: {k: compute_stats(v) for k, v in vals.items()}
        for m, vals in agg_by_method.items()
    }
    print_summary(summary)

    # PNG graf
    if HAS_MPL:
        try:
            methods_list  = list(agg_by_method.keys())
            means_pps     = [summary[m]['pps']['mean'] or 0 for m in methods_list]
            stds_pps      = [summary[m]['pps']['std']  or 0 for m in methods_list]

            # GPU metody
            gpu_methods   = [m for m in methods_list if any(
                r.get('cuda_transfer_in_ms') is not None
                for r in results if r['method'] == m
            )]
            mean_cuda_transfer_in = [
                sum(r['cuda_transfer_in_ms'] for r in results if r['method'] == m) /
                max(1, sum(1 for r in results if r['method'] == m))
                for m in gpu_methods
            ]
            mean_cuda_kernel = [
                sum(r['cuda_kernel_ms'] for r in results if r['method'] == m) /
                max(1, sum(1 for r in results if r['method'] == m))
                for m in gpu_methods
            ]

            fig, axes = plt.subplots(1, 2, figsize=(14, 5))

            axes[0].bar(methods_list, means_pps, yerr=stds_pps, capsize=5)
            axes[0].set_ylabel("Pakety za sekundu (priemer +/- std)")
            axes[0].set_title("Porovnanie metod : pocet paketov")
            axes[0].tick_params(axis='x', rotation=15)

            if gpu_methods:
                x = range(len(gpu_methods))
                axes[1].bar(x, mean_cuda_transfer_in, label='Prenos RAM->GPU')
                axes[1].bar(x, mean_cuda_kernel, bottom=mean_cuda_transfer_in,
                            label='Vypocet GPU')
                axes[1].set_xticks(list(x))
                axes[1].set_xticklabels(gpu_methods, rotation=15)
                axes[1].set_ylabel("Cas (ms)")
                axes[1].set_title("GPU metody: rozpad casu")
                axes[1].legend()
            else:
                axes[1].set_visible(False)

            plt.tight_layout()
            plot_path = out_prefix + "_compare.png"
            plt.savefig(plot_path)
            print(f"[INFO] Graf ulozeny: {plot_path}")
        except Exception as e:
            print(f"  Generovanie grafu zlyhalo: {e}")


# CLI
def parse_args():
    p = argparse.ArgumentParser(
        description="DNS DPI CPU vs GPU: Naive, Aho-Corasick"
    )
    p.add_argument('-i', '--input',     required=True,
                   help='Vstupny pcap subor s DNS prevadzkou')
    p.add_argument('--methods',
                   default='cpu_naive,gpu_naive,gpu_ahocorasick',
                   help='Metody: cpu_naive, gpu_naive, gpu_ahocorasick')
    p.add_argument('-r', '--runs',      type=int, default=3,
                   help='Pocet merani (default: 3)')
    p.add_argument('--warmup',          type=int, default=1,
                   help='Pocet warmup behov (default: 1)')
    p.add_argument('--max-packets',     type=int, default=None,
                   help='Max pocet paketov')
    p.add_argument('--patterns-file',   required=True,
                   help='Textovy subor so signaturami (jeden vzor na riadok)')
    p.add_argument('--dns-port',        type=int, default=53,
                   help='DNS port (default: 53)')
    p.add_argument('--transport',       choices=['udp', 'tcp', 'both'], default='udp',
                   help='Typ transportu: udp, tcp, both (default: udp)')
    p.add_argument('--out-prefix',      default='dns_dpi_compare',
                   help='Prefix vystupnych suborov')
    p.add_argument('--cpu-core',        type=int, default=0,
                   help='CPU jadro (default: 0)')
    return p.parse_args()

if __name__ == '__main__':
    args = parse_args()

    pin_to_single_core(args.cpu_core)

    if not os.path.exists(args.input):
        print(f"Vstupny pcap subor neexistuje: {args.input}")
        sys.exit(2)

    # Signatury sa nacitavaju zo suboru (povinne)
    with open(args.patterns_file, 'rb') as pf:
        patterns = [line.strip() for line in pf if line.strip()]
    print(f"[INFO] Nacitanych {len(patterns)} signatur zo suboru {args.patterns_file}")
    patterns = [encode_pattern(p) for p in patterns]
    methods = [m.strip() for m in args.methods.split(',') if m.strip()]

    if any('gpu' in m for m in methods) and not HAS_CUPY:
        print("Upozornenie: GPU metody pozadovane ale CuPy nie je dostupne.")

    run_bench(
        args.input, methods, patterns,
        runs=args.runs,
        warmup=args.warmup,
        max_packets=args.max_packets,
        dns_port=args.dns_port,
        transport=args.transport,
        out_prefix=args.out_prefix
    )
