from statistics import median, median_low


def unusual_length(path, previous, minimum):
    lengths = [len(p) for p in previous if p and all(type(a) is int for a in p)]
    if len(lengths) < minimum or not all(type(a) is int for a in path):
        return False
    center = median(lengths)
    deviations = [abs(length - center) for length in lengths]
    return len(path) > center + max(3, 3 * median_low(deviations))
