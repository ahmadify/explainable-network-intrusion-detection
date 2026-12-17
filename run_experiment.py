"""Command-line entry point for the complete offline benchmark."""
import argparse

from src.ids import run_experiment

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data-dir", default="data/raw")
    p.add_argument("--output", default="results")
    p.add_argument("--jobs", type=int, default=4)
    args = p.parse_args()
    run_experiment(args.data_dir, args.output, args.jobs)
