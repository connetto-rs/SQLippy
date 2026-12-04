//! Documentation texts compared by their words, so line breaks and
//! indentation do not tell two texts apart.

/// Each item whose documentation has the words of an earlier item's, paired
/// with the earliest item documented with them.
pub(crate) fn repeated_documentation<T: Copy>(mut documented: Vec<(T, &str)>) -> Vec<(T, T)> {
    documented.sort_by(|left, right| left.1.split_whitespace().cmp(right.1.split_whitespace()));
    let mut repeats = Vec::new();
    for group in
        documented.chunk_by(|left, right| left.1.split_whitespace().eq(right.1.split_whitespace()))
    {
        if let Some(((first, _), later)) = group.split_first() {
            repeats.extend(later.iter().map(|&(item, _)| (item, *first)));
        }
    }
    repeats
}
