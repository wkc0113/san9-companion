"""Generate fixed injection data from the separately repaired 2026 evidence.

The state record is NOT a CWnd: modern MFC objects never occupy recovered offsets.
No original host instructions are executed and no old injector is linked.
"""
from pathlib import Path
import json
import re
from pe_image import PEImage
from runtime_layout import header as layout_header
from injection_names import header as injection_header, name_symbols, name_fields

from project_paths import PROJECT_ROOT, SOURCE_ROOT
OUT = SOURCE_ROOT / 'generated'

# Steam San9WPK.exe (PE2) address/immediate overrides for StateConstants.inc.
PE2_STATE_OVERRIDES = {
    4404: '6352862',
    5216: '4554627',
    6224: '0x40d13b + 4',
    6228: '0x40c33f + 6',
    6236: '4972071',
    6248: '5325120',
    6260: '5325008',
    6272: '4837503',
    6284: '4801287',
    6296: '4822000',
    6308: '4785720',
    6320: '4782397',
    6332: '4860258',
    6344: '4824477',
    6356: '4826191',
    6368: '4803806',
    6380: '4805612',
    6392: '4813899',
    6404: '4820909',
    6416: '4985935',
    6428: '4985974',
    6440: '6350026',
    6444: '28655616',
    6448: '282248',
    6452: '5299090',
    6464: '5274138',
    6468: '5274430',
    6480: '5273824',
    6492: '4888791',
    6504: '4891426',
    6512: '0xFC9AE9E8',
    6516: '4891669',
    6528: '4945937',
    6540: '4824026',
    6552: '4956551',
    6564: '4956888',
    6576: '5803801',
    6584: '4750374',
    6596: '5288251',
    6600: '4543891',
    6604: '4544180',
    6616: '5288239',
    6620: '4543833',
    6624: '4544164',
    6636: '4972071',
    6648: '5864008',
    6652: '24',
    6656: '44',
    6660: '4828986',
    6672: '5273667',
    6676: '0x1A7FF83B',
    6680: '0x1A75FF85',
    6684: '4894686',
    6696: '6349687',
    6700: '4520299',
    6712: '5860492',
    6716: '4635161',
    6728: '4438052',
    6740: '4826044',
    6752: '4825837',
    6764: '4970612',
    6772: '0xFFFFD7D8',
    6776: '4967994',
    6788: '4966396',
    6800: '4625523',
    6812: '4979140',
    6824: '4980584',
    6836: '4963542',
    6840: '4962117',
    6844: '160',
    6848: '80',
    6852: '4920992',
    6864: '4978529',
    6876: '6715096',
    6888: '4837025',
    6900: '4837084',
    6912: '4836878',
    6924: '4989168',
    6928: '4907565',
    6940: '4872483',
    6952: '4852086',
    6964: '4943574',
    6968: '0xFFF9F586',
    6972: '0xFFF9F626',
    6976: '4857805',
    6988: '5276979',
    6992: '6423560',
    6996: '6424000',
    7000: '4995568',
    7004: '0xFFF631BC',
    7008: '0xFFFA329C',
    7012: '4898428',
    7016: '4928881',
    7020: '4897200',
    7024: '4928176',
    7028: '5323494',
    7040: '4834671',
    7052: '4834556',
    7064: '4956418',
    7076: '4956753',
    7088: '4423354',
    7100: '5288260',
    7108: '4968663',
    7120: '5287456',
    7132: '4961663',
    7136: '4870368',
    7140: '4946160',
    7144: '5002464',
    7152: '106',
    7156: '5834512',
    7168: '4395683',
    7180: '4602289',
    7184: '50283',
    7188: '54859',
    7192: '4899393',
    7204: '5300793',
    7208: '4621727',
    7220: '5265935',
    7228: '297',
    7232: '5235861',
    7244: '4541434',
    7256: '4827680',
    7268: '4887474',
    7280: '4887373',
    7292: '4744360',
    7304: '4451447',
    7316: '4909627',
    7328: '4910089',
    7340: '5806943',
    7348: '4904349',
    7360: '5273467',
    7364: '4229709',
    7372: '5016147',
    7384: '5045200',
    7388: '5291006',
    7400: '4434355',
    7404: '4472952',
    7408: '4544493',
    7420: '4809280',
    7424: '4809299',
    7436: '5361899',
    7448: '4458800',
    7452: '6471592',
    7456: '6422528',
    7460: '5193728',
    7464: '4764055',
    7468: '4944112',
    7476: '16',
    7480: '5386822',
    7492: '4565427',
    7496: '4586557',
    7500: '5653719',
    7520: '4971502',
    7532: '6716008',
    7544: '6716028',
    7548: '6715952',
    7552: '6715960',
    7556: '6716032',
    7568: '4758309',
    7580: '6714674',
    7592: '4305213',
    7604: '4305221',
    7616: '22087640',
}


def scalar_array(row):
    """IDA may define an array while ctree also reads its first scalar element.

    Keep the scalar lvalue (including &name), and translate indexed uses to an
    explicit array view. Never let a scalar address operand decay to a pointer.
    """
    return (row['defined_array'] and not row['array'] and not row['string']
            and '*' not in row['type'])


def write_crlf(path, text):
    path.write_bytes(text.replace('\r\n', '\n').replace('\n', '\r\n').encode('utf-8'))


def generate(output=OUT):
    output.mkdir(parents=True, exist_ok=True)
    write_crlf(output / "RuntimeLayout2026.h", layout_header())
    write_crlf(output / "InjectionNames2026.h", injection_header())
    objects = json.loads((PROJECT_ROOT / 'recovery/evidence/runtime/objects.json').read_text(encoding='utf-8'))
    image = PEImage(PROJECT_ROOT / 'recovery/sample-2026/San9PKHard.exe')
    (output / 'OfficialLoyalty.inc').write_text(','.join(str(x) for x in image.read(0x41CD60,77)),encoding='utf-8')
    macros = []
    for row in objects.values():
        va, name = row['va'], row['name']
        if not 0x41F000 <= va < 0x430000 or not name:
            continue
        typ = row['defined_type'] or row['type']
        if name.startswith('sub_'):
            expr = f'pointer<BYTE>(0x{va:X})'
        elif row['string']:
            expr = f'pointer<char>(0x{va:X})'
        elif scalar_array(row):
            expr = f'global<{row["type"]}>(0x{va:X})'
        elif row['defined_array']:
            typ = typ.split('[')[0].strip()
            expr = f'pointer<{typ}>(0x{va:X})'
        else:
            typ = typ.replace('_UNKNOWN', 'DWORD')
            expr = f'global<{typ}>(0x{va:X})'
        macros.append(f'#define {name} ({expr})')
    write_crlf(output / 'Symbols.inc', name_symbols('\n'.join(macros)+'\n'))
    ctor = (PROJECT_ROOT / 'recovery/evidence/runtime/sub_408670.c').read_text(encoding='utf-8')
    constants = []
    for offset, value in re.findall(r'\*\(this \+ (\d+)\) = (.*?);', ctor):
        offset = int(offset)*4
        if offset >= 7624:
            continue
        value = re.sub(r'\(char \*\)&loc_([0-9A-F]+)', r'0x\1', value)
        if not re.fullmatch(r'[-\dA-Fa-fx +]+', value):
            raise ValueError(value)
        if offset == 6572:
            # m_dwOldOfficerBasicInt: the companion reversed the two displacements.
            # TC-101 at 0x4B2E37 is 60 8B 4E 58 (san9-remake RE-SAN9PK-0067).
            # Undo uses captured session bytes; this corrects the legacy registration.
            if int(value, 0) != 0x604E8B58:
                raise ValueError('Officer ability old-byte registration changed in evidence')
            value = '0x584E8B60'
        value = PE2_STATE_OVERRIDES.get(offset, value)
        constants.append(f'field<DWORD>({offset}) = static_cast<DWORD>({value});')
    write_crlf(output / 'StateConstants.inc', name_fields('\n'.join(constants)+'\n'))
    print('Generated fixed 2026 injection data; maintained C++ source is untouched.')


if __name__ == '__main__':
    generate()
