#!/usr/bin/env python3
# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Run a 2-qubit Bell-state circuit, locally or on a real IBM quantum computer.

This is a separate example. The Tahsin web page does NOT connect to any quantum service.
A browser page on github.io cannot call IBM's login endpoint (it sends no CORS headers), and
an API key must never be typed into a public page or committed to a repository.

Setup (on your own computer):
    pip install qiskit qiskit-ibm-runtime
    export IBM_QUANTUM_TOKEN="your 44-character API key"     # never put it in a file you commit
    export IBM_QUANTUM_INSTANCE="your instance CRN"          # optional

Usage:
    python3 examples/ibm_quantum_bell.py --local      # no account, qiskit's built-in simulator
    python3 examples/ibm_quantum_bell.py              # real hardware, uses your Open Plan minutes

Expected result: almost only '00' and '11'. On real hardware a few '01' and '10' appear because of noise.
The Open Plan is free but limited (about 10 minutes of quantum processor time per 28 days, per IBM's docs).
This script is small enough to use a few seconds of that. Do not upgrade to a paid plan for it.
This is a toy circuit. It is not Shor's algorithm and it does not break any key.
"""
import argparse, os, sys

SHOTS = 1024

def bell():
    from qiskit import QuantumCircuit
    qc = QuantumCircuit(2)
    qc.h(0); qc.cx(0, 1); qc.measure_all()
    return qc

def run_local():
    from qiskit.providers.basic_provider import BasicSimulator
    from qiskit import transpile
    be = BasicSimulator()
    return be.run(transpile(bell(), be), shots=SHOTS).result().get_counts(), 'local simulator'

def run_ibm():
    token = os.environ.get('IBM_QUANTUM_TOKEN')
    if not token:
        sys.exit('Set IBM_QUANTUM_TOKEN in your environment first (see the top of this file).')
    from qiskit_ibm_runtime import QiskitRuntimeService, SamplerV2
    from qiskit.transpiler import generate_preset_pass_manager
    kw = {'token': token}
    if os.environ.get('IBM_QUANTUM_INSTANCE'): kw['instance'] = os.environ['IBM_QUANTUM_INSTANCE']
    service = QiskitRuntimeService(**kw)
    backend = service.least_busy(simulator=False, operational=True)
    isa = generate_preset_pass_manager(backend=backend, optimization_level=1).run(bell())
    job = SamplerV2(mode=backend).run([isa], shots=SHOTS)
    print('Job ID:', job.job_id())
    return job.result()[0].data.meas.get_counts(), backend.name

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--local', action='store_true')
    counts, where = (run_local if ap.parse_args().local else run_ibm)()
    print('Ran on:', where)
    for k, v in sorted(counts.items()): print(k, v)

if __name__ == '__main__': main()
