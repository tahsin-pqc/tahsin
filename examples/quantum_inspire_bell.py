#!/usr/bin/env python3
# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Run a 2-qubit Bell-state circuit on Quantum Inspire (QuTech / TU Delft), free account.

This is a separate example. The Tahsin web page does NOT connect to any quantum service.
Quantum Inspire's API sends no CORS headers (checked with a preflight from the Tahsin origin),
and login is an interactive browser flow, so a static page cannot use it. Run this on your own computer.

Setup (on your own computer):
    pip install qiskit qiskit-quantuminspire quantuminspire
    qi login            # opens a browser; log in to your free Quantum Inspire account.
                        # The login is stored by the qi tool in your home folder, not in this repo.

Usage:
    python3 examples/quantum_inspire_bell.py --local          # no account, qiskit's built-in simulator
    python3 examples/quantum_inspire_bell.py                  # Quantum Inspire "QX emulator" (a simulator)
    python3 examples/quantum_inspire_bell.py --backend "Tuna-17"   # a real chip, if it is online

Which backend is real: "QX emulator" and "Ry emulator" are simulators. "Tuna-5", "Tuna-9" and
"Tuna-17" are the platform's superconducting chips (per quantuminspire.com/backends). Their status
changes; the script prints provider.backends() so you can see what exists. A chip can be offline or
busy, and real-chip results contain noise: expect mostly '00' and '11' plus some '01' and '10'.

Method follows the official docs: https://qutech-delft.github.io/qiskit-quantuminspire/getting_started/submitting.html
This is a toy circuit. It is not Shor's algorithm and it does not break any key.
"""
import argparse

SHOTS = 1024

def bell():
    from qiskit import QuantumCircuit
    qc = QuantumCircuit(2, 2)
    qc.h(0); qc.cx(0, 1); qc.measure([0, 1], [0, 1])
    return qc

def run_local():
    from qiskit.providers.basic_provider import BasicSimulator
    from qiskit import transpile
    be = BasicSimulator()
    return be.run(transpile(bell(), be), shots=SHOTS).result().get_counts(), 'local simulator'

def run_qi(name):
    from qiskit import transpile
    from qiskit_quantuminspire.qi_provider import QIProvider
    provider = QIProvider()                      # uses the login saved by `qi login`
    print('Backends:', provider.backends())
    backend = provider.get_backend(name)
    qc = transpile(bell(), backend)              # adapts gates to what the backend supports
    result = backend.run(qc, shots=SHOTS).result()
    if getattr(result, 'system_messages', None):
        print('System messages:', result.system_messages)
    return result.get_counts(), name

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--local', action='store_true')
    ap.add_argument('--backend', default='QX emulator')
    a = ap.parse_args()
    counts, where = run_local() if a.local else run_qi(a.backend)
    print('Ran on:', where)
    for k, v in sorted(counts.items()): print(k, v)

if __name__ == '__main__':
    main()
