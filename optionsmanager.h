/*!
   QCVECheckReport project

   @file: optionsmanager.h

   @author: Raffaele de Cicco <decicco.raffaele@gmail.com>

   @abstract:
   This tool is able to create a report to analyze CVE of a yocto build image using CVECheck json report and
   NVD CVE DB of NIST created by the same tool retriving information by https://www.nist.gov/

   @copyright: Copyright 2024 Raffaele de Cicco <decicco.raffaele@gmail.com>

   @legalese:
   Licensed under the General Public License, Version 3.0 (the "License");
   you may not use this file except in compliance with the License.
   See file gnu-gpl-v3.0.md or obtain a copy of the License at

       https://www.gnu.org/licenses/gpl-3.0.html

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
 */

#ifndef OPTIONSMANAGER_H
#define OPTIONSMANAGER_H

#include <qobject.h>

struct OptionsParameters {
    QString nvdRootURL;
    QString cveRootURL;
};

class OptionsManager {
    OptionsManager() = default;

public:
    static OptionsManager& getInstance() {
        static OptionsManager instance;
        return instance;
    };

    virtual ~OptionsManager() = default;

    OptionsParameters getOptionsParameters();
    void setOptionsParameters(const OptionsParameters& parameters);
    bool saveOptions();
    bool loadOptions();

protected:
    OptionsParameters m_parameters;
};

static OptionsManager& optionsManager = OptionsManager::getInstance();

#endif // OPTIONSMANAGER_H
