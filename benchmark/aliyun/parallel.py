from concurrent.futures import ThreadPoolExecutor, as_completed


class ParallelStageError(RuntimeError):
    def __init__(self, stage, failures):
        self.stage = stage
        self.failures = failures
        preview = "; ".join(
            f"{key}: {value}" for key, value in list(failures.items())[:8]
        )
        super().__init__(f"{stage} failed for {len(failures)} target(s): {preview}")


def parallel_map(stage, items, worker, key=lambda item: str(item), max_workers=16):
    """Run one independent operation per item and preserve input ordering."""
    items = list(items)
    if not items:
        return []

    results = [None] * len(items)
    failures = {}
    workers = max(1, min(int(max_workers), len(items)))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(worker, item): (index, item)
            for index, item in enumerate(items)
        }
        for future in as_completed(futures):
            index, item = futures[future]
            try:
                results[index] = future.result()
            except Exception as error:  # keep all region failures for one diagnosis
                failures[key(item)] = str(error)

    if failures:
        raise ParallelStageError(stage, failures)
    return results
