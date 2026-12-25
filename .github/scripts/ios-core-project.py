"""Disconnect only the three extension dependencies and their copy phase in App."""

import re
import sys
from pathlib import Path


def core_project(source):
    # CocoaPods rewrites the project. Resolve references after sync and fail on
    # an unexpected graph instead of deleting targets or shared Swift files.
    objects = dict(re.findall(
        r'^\t\t([A-F0-9]{24}) /\* .*? \*/ = \{\n([\s\S]*?)^\t\t\};',
        source, re.M,
    ))
    app, = [body for body in objects.values() if '\t\t\tisa = PBXNativeTarget;' in body
            and '\t\t\tname = App;' in body]

    def references(body, field):
        block, = re.findall(rf'^\t\t\t{field} = \(\n([\s\S]*?)^\t\t\t\);', body, re.M)
        return [line.strip().split(' ', 1)[0].rstrip(',') for line in block.splitlines()]

    extensions = ['OpenChamberNotificationService', 'OpenChamberShare', 'OpenChamberWidget']
    dependencies = references(app, 'dependencies')
    names = []
    for dep in dependencies:
        target, = re.findall(r'\btarget = ([A-F0-9]{24}) ', objects[dep])
        name, = re.findall(r'\bname = (\w+);', objects[target])
        names.append(name)
    if sorted(names) != extensions:
        raise ValueError('Unexpected App dependencies')

    phases = references(app, 'buildPhases')
    embed, = [key for key in phases if 'name = "Embed App Extensions";' in objects[key]]
    files = references(objects[embed], 'files')
    products = re.findall(r'/\* (\w+)\.appex in Embed App Extensions \*/,', objects[embed])
    if len(files) != 3 or sorted(products) != extensions:
        raise ValueError('Unexpected extension copy phase')

    edited = app
    for key in [embed, *dependencies]:
        edited, count = re.subn(rf'^\t\t\t\t{key} /\* .* \*/,\n', '', edited, flags=re.M)
        if count != 1:
            raise ValueError(f'Expected a single App reference to {key}')
    return source.replace(app, edited, 1)


if __name__ == '__main__':
    project = Path(sys.argv[1])
    result = core_project(project.read_text(encoding='utf-8'))
    project.write_text(result, encoding='utf-8')
