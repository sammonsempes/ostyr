use crate::types::{SignatureError, VersionInfo, VersionParts};
use object::endian::{LittleEndian as LE, U16};
use object::pe;
use object::pod::Pod;
use object::read::pe::{ResourceDirectory, ResourceDirectoryTable};
use object::read::ReadRef;
use std::mem::size_of;


const PE_SIGNATURE_BYTES: u64 = 4;


const MAX_SECTIONS: usize = 96;


const RESOURCE_DIRECTORY_INDEX: u64 = 2;


const RT_VERSION: u32 = 16;


const MAX_VERSION_BYTES: usize = 0x1_0000;


const BLOCK_HEADER_BYTES: usize = 6;


const MAX_KEY_UNITS: usize = 64;


const MAX_STRING_UNITS: usize = 256;


const MAX_BLOCKS: usize = 256;


const WORD_BYTES: usize = 4;


const UNIT_BYTES: usize = 2;


const ROOT_KEY: &str = "VS_VERSION_INFO";


const FIXED_INFO_BYTES: u16 = 52;


const FIXED_INFO_SIGNATURE: u32 = 0xFEEF_04BD;


const FIXED_VERSION_OFFSET: usize = 8;


const STRING_FILE_INFO: &str = "StringFileInfo";


const KEY_ORIGINAL_FILE_NAME: &str = "OriginalFilename";


const KEY_INTERNAL_NAME: &str = "InternalName";


const KEY_PRODUCT_NAME: &str = "ProductName";


const KEY_FILE_DESCRIPTION: &str = "FileDescription";


const KEY_COMPANY_NAME: &str = "CompanyName";


const KEY_FILE_VERSION: &str = "FileVersion";


/// The largest file the version and digest steps read, in bytes.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;


struct Block {
    end: usize,
    key: String,
    value_offset: usize,
    value_units: usize,
}


fn bytes_at<const LENGTH: usize>(bytes: &[u8], offset: usize) -> Option<[u8; LENGTH]> {
    bytes.get(offset..)?.get(..LENGTH)?.try_into().ok()
}


fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes_at::<UNIT_BYTES>(bytes, offset).map(u16::from_le_bytes)
}


fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes_at::<WORD_BYTES>(bytes, offset).map(u32::from_le_bytes)
}


fn align_word(offset: usize) -> usize {
    offset.next_multiple_of(WORD_BYTES)
}


fn read_pod<Record: Pod>(bytes: &[u8], offset: u64) -> Option<&Record> {
    bytes.read_at::<Record>(offset).ok()
}


fn optional_header_size(magic: u16) -> Option<u64> {
    match magic {
        pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC => u64::try_from(size_of::<pe::ImageOptionalHeader32>()).ok(),
        pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => u64::try_from(size_of::<pe::ImageOptionalHeader64>()).ok(),
        _ => None,
    }
}


fn directory_count(bytes: &[u8], optional: u64, magic: u16) -> Option<u32> {
    match magic {
        pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC => {
            read_pod::<pe::ImageOptionalHeader32>(bytes, optional).map(|header| header.number_of_rva_and_sizes.get(LE))
        }
        _ => read_pod::<pe::ImageOptionalHeader64>(bytes, optional).map(|header| header.number_of_rva_and_sizes.get(LE)),
    }
}


fn rva_to_offset(bytes: &[u8], table: u64, sections: usize, rva: u32) -> Option<usize> {
    let header_bytes = u64::try_from(size_of::<pe::ImageSectionHeader>()).ok()?;
    (0..sections.min(MAX_SECTIONS)).find_map(|index| {
        let at = table.checked_add(u64::try_from(index).ok()?.checked_mul(header_bytes)?)?;
        let section = read_pod::<pe::ImageSectionHeader>(bytes, at)?;
        let inside = rva
            .checked_sub(section.virtual_address.get(LE))
            .filter(|delta| *delta < section.size_of_raw_data.get(LE))?;
        usize::try_from(section.pointer_to_raw_data.get(LE).checked_add(inside)?).ok()
    })
}


fn first_table<'data>(entry: Option<&pe::ImageResourceDirectoryEntry>, directory: ResourceDirectory<'data>) -> Option<ResourceDirectoryTable<'data>> {
    entry?.data(directory).ok()?.table()
}


fn version_data(bytes: &[u8]) -> Option<&[u8]> {
    let pe_offset = u64::from(read_pod::<pe::ImageDosHeader>(bytes, 0)?.nt_headers_offset());
    let file_header = read_pod::<pe::ImageFileHeader>(bytes, pe_offset.checked_add(PE_SIGNATURE_BYTES)?)?;
    let optional = pe_offset
        .checked_add(PE_SIGNATURE_BYTES)?
        .checked_add(u64::try_from(pe::IMAGE_SIZEOF_FILE_HEADER).ok()?)?;
    let magic = read_pod::<U16<LE>>(bytes, optional)?.get(LE);
    let directories = directory_count(bytes, optional, magic)?;
    (u64::from(directories) > RESOURCE_DIRECTORY_INDEX).then_some(())?;
    let entry_bytes = u64::try_from(size_of::<pe::ImageDataDirectory>()).ok()?;
    let entry = optional
        .checked_add(optional_header_size(magic)?)?
        .checked_add(RESOURCE_DIRECTORY_INDEX.checked_mul(entry_bytes)?)?;
    let table = optional.checked_add(u64::from(file_header.size_of_optional_header.get(LE)))?;
    let sections = usize::from(file_header.number_of_sections.get(LE));
    let root_offset = rva_to_offset(
        bytes,
        table,
        sections,
        read_pod::<pe::ImageDataDirectory>(bytes, entry)?.virtual_address.get(LE),
    )?;
    let directory = ResourceDirectory::new(bytes.get(root_offset..)?);
    let root = directory.root().ok()?;
    let named = usize::from(root.header.number_of_named_entries.get(LE));
    let version_entry = root
        .entries
        .iter()
        .skip(named)
        .find(|candidate| candidate.name_or_id.get(LE) == RT_VERSION);
    let type_directory = first_table(version_entry, directory)?;
    let name_directory = first_table(type_directory.entries.first(), directory)?;
    let leaf = name_directory.entries.first()?.data(directory).ok()?.data()?;
    let start = rva_to_offset(bytes, table, sections, leaf.offset_to_data.get(LE))?;
    let size = usize::try_from(leaf.size.get(LE)).ok()?;
    (size <= MAX_VERSION_BYTES).then_some(())?;
    bytes.get(start..start.checked_add(size)?)
}


fn utf16_at(data: &[u8], offset: usize, units: usize) -> Option<Vec<u16>> {
    (0..units)
        .map(|index| u16_at(data, offset.checked_add(index.checked_mul(UNIT_BYTES)?)?))
        .collect()
}


fn block_at(data: &[u8], offset: usize) -> Option<Block> {
    let length = usize::from(u16_at(data, offset)?);
    let value_units = usize::from(u16_at(data, offset.checked_add(UNIT_BYTES)?)?);
    let end = offset.checked_add(length)?;
    let key_start = offset.checked_add(BLOCK_HEADER_BYTES)?;
    (length >= BLOCK_HEADER_BYTES && end <= data.len()).then_some(())?;
    let key_units = (0..MAX_KEY_UNITS)
        .map_while(|index| u16_at(data, key_start.checked_add(index.checked_mul(UNIT_BYTES)?)?))
        .take_while(|unit| *unit != 0)
        .collect::<Vec<_>>();
    let key_end = key_start.checked_add(key_units.len().checked_add(1)?.checked_mul(UNIT_BYTES)?)?;
    (key_end <= end).then_some(())?;
    Some(Block {
        end,
        key: String::from_utf16(&key_units).ok()?,
        value_offset: align_word(key_end),
        value_units,
    })
}


fn children(data: &[u8], start: usize, end: usize) -> impl Iterator<Item = Block> + '_ {
    std::iter::successors(Some(start), move |offset| {
        block_at(data, *offset).map(|block| align_word(block.end)).filter(|next| *next < end)
    })
    .take(MAX_BLOCKS)
    .filter_map(|offset| block_at(data, offset))
}


fn string_value(data: &[u8], block: &Block) -> Option<String> {
    (block.value_units <= MAX_STRING_UNITS).then_some(())?;
    let units = utf16_at(data, block.value_offset, block.value_units)?;
    let text_units = units.split(|unit| *unit == 0).next().unwrap_or(&[]);
    String::from_utf16(text_units).ok()
}


fn named_string(data: &[u8], table: &Block, name: &str) -> Option<String> {
    children(data, table.value_offset, table.end)
        .find(|entry| entry.key == name)
        .and_then(|entry| string_value(data, &entry))
}


fn fixed_version(data: &[u8], root: &Block) -> Option<VersionParts> {
    let value_bytes = u16_at(data, UNIT_BYTES)?;
    (value_bytes == FIXED_INFO_BYTES && root.key == ROOT_KEY).then_some(())?;
    (u32_at(data, root.value_offset)? == FIXED_INFO_SIGNATURE).then_some(())?;
    let most = u32_at(data, root.value_offset.checked_add(FIXED_VERSION_OFFSET)?)?;
    let least = u32_at(data, root.value_offset.checked_add(FIXED_VERSION_OFFSET + WORD_BYTES)?)?;
    let (major, minor) = split_half(most);
    let (build, revision) = split_half(least);
    Some([major, minor, build, revision])
}


fn split_half(value: u32) -> (u16, u16) {
    let [first, second, third, fourth] = value.to_be_bytes();
    (u16::from_be_bytes([first, second]), u16::from_be_bytes([third, fourth]))
}


fn version_from_data(data: &[u8]) -> Option<VersionInfo> {
    let root = block_at(data, 0)?;
    let fixed = fixed_version(data, &root)?;
    let after_fixed = align_word(root.value_offset.checked_add(usize::from(FIXED_INFO_BYTES))?);
    let info = children(data, after_fixed, root.end).find(|block| block.key == STRING_FILE_INFO)?;
    let table = children(data, info.value_offset, info.end).next()?;
    Some(VersionInfo {
        original_file_name: named_string(data, &table, KEY_ORIGINAL_FILE_NAME),
        internal_name: named_string(data, &table, KEY_INTERNAL_NAME),
        product_name: named_string(data, &table, KEY_PRODUCT_NAME),
        file_description: named_string(data, &table, KEY_FILE_DESCRIPTION),
        company_name: named_string(data, &table, KEY_COMPANY_NAME),
        file_version: fixed,
        file_version_text: named_string(data, &table, KEY_FILE_VERSION),
    })
}


/// Reads the name strings (each optional) and the fixed file version from the PE version resource of `bytes` (the bytes the digest covers), every offset bounded.
pub fn parse_version(bytes: &[u8]) -> Result<VersionInfo, SignatureError> {
    version_data(bytes).and_then(version_from_data).ok_or(SignatureError::NoVersionInfo)
}
