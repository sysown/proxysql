# GitHub can replace a draft's temporary tag with an untagged-* identifier.
# Retain the source commit and original branch-specific staging title in that case.
def package_release_matches($sha; $tag):
    .draft == true and .target_commitish == $sha and
    (.tag_name == $tag or
        (((.tag_name // "") | startswith("untagged-")) and
         ((.name // "") | startswith($tag + " - "))));
