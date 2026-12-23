fn blank() -> Vec<u8> {
    blank_with_xref(lopdf::xref::XrefType::CrossReferenceStream)
}

fn scanner_pdf() -> (Vec<u8>, Vec<u8>) {
    let standard = blank_with_xref(lopdf::xref::XrefType::CrossReferenceTable);
    let start = lopdf::Document::load_mem(&standard).unwrap().xref_start;
    let mut short = standard[..start].to_vec();
    for line in standard[start..].split_inclusive(|b| *b == b'\n') {
        if line.len() == 20 && (line.ends_with(b" n \n") || line.ends_with(b" f \n")) {
            short.extend_from_slice(&line[..18]);
            short.push(b'\n');
        } else {
            short.extend_from_slice(line);
        }
    }
    assert!(short.len() < standard.len());
    (short, standard)
}

fn blank_with_xref(kind: lopdf::xref::XrefType) -> Vec<u8> {
    use lopdf::{Document, dictionary};
    let mut d = Document::with_version("1.7");
    d.reference_table.cross_reference_type = kind;
    let tree = d.new_object_id();
    let page=d.add_object(dictionary!{"Type"=>"Page","Parent"=>tree,"MediaBox"=>vec![0.into(),0.into(),612.into(),792.into()],"Resources"=>dictionary!{}});
    d.objects.insert(
        tree,
        dictionary! {"Type"=>"Pages","Kids"=>vec![page.into()],"Count"=>1}.into(),
    );
    let root = d.add_object(dictionary! {"Type"=>"Catalog","Pages"=>tree});
    d.trailer.set("Root", root);
    let mut pdf = Vec::new();
    d.save_to(&mut pdf).unwrap();
    pdf
}
